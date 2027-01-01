"""Azure CLI and loopback LiteLLM adapters. Run from the gateway repository root."""
import argparse
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from uuid import UUID

import yaml

from pipelines.customers.reconcile import OnboardingError, load_customers, reconcile


def azure_metadata(*args):
    try:
        result = json.loads(subprocess.check_output(
            ["az", *args, "--only-show-errors", "-o", "json"], stderr=subprocess.PIPE, timeout=30))
    except (OSError, subprocess.SubprocessError, ValueError):
        raise OnboardingError(f"Azure {args[0]} lookup failed. Check sc-dev access and resource names.") from None
    if not isinstance(result, dict):
        raise OnboardingError("Unexpected Azure metadata")
    return result


def resolve_identities(customers):
    """Resolve all enabled workload bindings before making any changes."""
    scope = yaml.safe_load(Path("environments/dev/variables.yml").read_text(encoding="utf-8"))["variables"]
    tenant = scope["identityTenantId"]
    subscription = scope["identitySubscriptionId"]
    group = scope["identityResourceGroup"]
    account = azure_metadata("account", "show")
    if account.get("tenantId") != tenant or account.get("id") != subscription:
        raise OnboardingError("Azure account does not match the dev tenant and subscription")
    records = []
    seen = set()
    for customer in customers:
        name = customer.managed_identity_name
        if not customer.enabled or not name:
            continue
        item = azure_metadata("identity", "show", "--subscription", subscription,
                              "--resource-group", group, "--name", name)
        expected = (f"/subscriptions/{subscription}/resourceGroups/{group}/providers/"
                    f"Microsoft.ManagedIdentity/userAssignedIdentities/{name}")
        if item.get("tenantId") != tenant or str(item.get("id")).lower() != expected.lower():
            raise OnboardingError(f"Unexpected tenant or managed identity resource for {customer.name}")
        client = item.get("clientId")
        if (not isinstance(client, str) or not re.fullmatch(
                r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", client)
                or not UUID(client).int or client.lower() in seen):
            raise OnboardingError(f"Missing, invalid or duplicate client ID for {customer.name}")
        seen.add(client.lower())
        records.append({"name": customer.name, "tenant": tenant, "client": client.lower(),
                        "models": list(customer.models)})
    return records


class Vault:
    def __init__(self, name):
        self.name = name
        self.names = {s.lower() for s in json.loads(self.command("list", "--query", "[].name"))}

    def command(self, operation, *args):
        try:
            return subprocess.check_output(
                ["az", "keyvault", "secret", operation, "--vault-name", self.name,
                 "--only-show-errors", "-o", "json", *args], stderr=subprocess.PIPE, timeout=60)
        except subprocess.SubprocessError:
            raise OnboardingError(f"Key Vault {operation} failed. Check sc-dev access and secret state.") from None

    def read(self, name):
        if name not in self.names:
            return None
        item = json.loads(self.command("show", "--name", name))
        if not item["attributes"]["enabled"] or not re.fullmatch(r"sk-[a-zA-Z0-9_-]{20,}", item["value"]):
            raise OnboardingError("Disabled or malformed vault credential")
        if name != "litellm-master-key" and (item.get("tags") or {}).get("owner") != "gateway-onboarding":
            raise OnboardingError("Refusing to adopt a secret owned outside gateway onboarding")
        return item["value"]

    def publish_identities(self, records):
        name = "litellm-workload-identities"
        value = json.dumps(records, sort_keys=True, separators=(",", ":"))
        if name in self.names:
            old = json.loads(self.command("show", "--name", name))
            if (not old["attributes"]["enabled"] or
                    (old.get("tags") or {}).get("owner") != "gateway-onboarding"):
                raise OnboardingError("Identity registry disabled or managed externally")
            if old["value"] == value:
                return
        self.command("set", "--name", name, "--value", value,
                     "--tags", "owner=gateway-onboarding", "--query", "id")

    def create(self, name):
        # The onboarding stage's exclusive lock serializes list/create across runs.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "key"
            path.touch(mode=0o600)
            path.write_text("sk-" + secrets.token_urlsafe(48), encoding="ascii")
            self.command("set", "--name", name, "--file", str(path),
                         "--tags", "owner=gateway-onboarding", "--query", "id")
        self.names.add(name)
        return self.read(name)


class Gateway:
    def __init__(self, port, master):
        self.port = port
        self.master = master

    def request(self, path, key, payload=None):
        # No proxy environment, redirect following, query credentials or response body logs.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request("GET" if payload is None else "POST", path,
                         body=None if payload is None else json.dumps(payload),
                         headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                raise OnboardingError(f"LiteLLM {path} returned HTTP {response.status}")
            return json.loads(response.read())
        finally:
            conn.close()

    def admin(self, path, payload):
        return self.request(path, self.master, payload)

    def info(self, **filters):
        records = self.admin("/v2/key/info", filters)["info"]
        if not isinstance(records, list):
            raise OnboardingError("Invalid LiteLLM key metadata response")
        return records

    def models(self, key):
        return {entry["id"] for entry in self.request("/v1/models", key)["data"]}


def select_pod(registry):
    pods = json.loads(subprocess.check_output([
        "kubectl", "-n", "gateway", "get", "pods", "--request-timeout=20s",
        "-l", "app.kubernetes.io/instance=litellm", "-o", "json"], timeout=45))
    for pod in pods["items"]:
        if pod["metadata"].get("deletionTimestamp"):
            continue
        containers = pod["spec"]["containers"]
        by_name = {c["name"]: c["image"] for c in containers}
        if (set(by_name) not in ({"litellm"}, {"litellm", "auth-proxy"}) or
                len(set(by_name.values())) != 1 or len(by_name) != len(containers)):
            continue
        expected = re.escape(registry) + r"\.azurecr\.io/gateway/litellm@sha256:[0-9a-f]{64}"
        if (re.fullmatch(expected, by_name["litellm"]) and
                any(c["name"] == "litellm" and c["ready"] for c in pod["status"].get("containerStatuses", []))):
            return pod["metadata"]["name"]
    raise OnboardingError("No ready, digest-pinned LiteLLM pod in gateway. Check the Flux rollout.")


@contextmanager
def tunnel(pod):
    with subprocess.Popen(["kubectl", "-n", "gateway", "port-forward", "--address", "127.0.0.1",
                           "pod/" + pod, ":4000"], stdout=subprocess.PIPE, text=True) as proc:
        try:
            match = re.match(r"Forwarding from 127\.0\.0\.1:(\d+) -> 4000", proc.stdout.readline())
            if not match:
                raise OnboardingError("Cannot establish sc-dev port-forward to LiteLLM")
            yield int(match[1])
        finally:
            proc.terminate()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--registry")
    parser.add_argument("--vault")
    args = parser.parse_args()
    customers = load_customers()
    print(f"Validated {len(customers)} dev customer declarations.")
    if not args.apply:
        return
    if not args.registry or not re.fullmatch(r"kv-gateway-[a-f0-9]{10}", args.vault or ""):
        raise OnboardingError("Expected dev registry and gateway vault")
    records = resolve_identities(customers)
    vault = Vault(args.vault)
    master = vault.read("litellm-master-key")
    if not master:
        raise OnboardingError("Gateway master key missing. Check platform provisioning.")
    with tunnel(select_pod(args.registry)) as port:
        gateway = Gateway(port, master)
        for customer in sorted(customers, key=lambda c: c.enabled):
            print(f"Reconciling {customer.alias}", flush=True)
            print(f"{customer.alias}: {reconcile(customer, vault, gateway)}")
    vault.publish_identities(records)


if __name__ == "__main__":
    try:
        main()
    except OnboardingError as exc:
        raise SystemExit(str(exc)) from None
    except Exception as exc:
        raise SystemExit(f"Onboarding failed ({type(exc).__name__}). Sensitive response details withheld.") from None
