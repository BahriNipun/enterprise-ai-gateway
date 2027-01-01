"""Offline tests. No Azure session, live keys or deployed LiteLLM required."""
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml

from pipelines.customers.onboard import Gateway, Vault, main, resolve_identities, select_pod, tunnel
from pipelines.customers.reconcile import Customer, OnboardingError, load_customers, reconcile


MEAL = Customer("meal-api", True, ("qwen",), 60, 10000)
KEY = "sk-" + "k" * 48
MASTER = "sk-" + "m" * 48


class FakeVault:
    def __init__(self):
        self.keys = {}

    def read(self, name):
        return self.keys.get(name)

    def create(self, name):
        assert name not in self.keys
        self.keys[name] = KEY
        return KEY


class FakeGateway:
    master = MASTER

    def __init__(self):
        self.record = None
        self.writes = []

    def info(self, **filters):
        if not self.record:
            return []
        if "key_aliases" in filters:
            return [self.record] if self.record["key_alias"] in filters["key_aliases"] else []
        return [self.record] if self.fingerprint in filters["keys"] else []

    def admin(self, path, payload):
        self.writes.append(path)
        key = payload.pop("key")
        if path == "/key/generate":
            assert self.record is None and key == KEY
            self.fingerprint = hashlib.sha256(key.encode()).hexdigest()
            self.record = dict(payload, blocked=False)
            return
        assert key == self.fingerprint
        if path == "/key/update":
            self.record.update(payload)
        elif path in ("/key/block", "/key/unblock"):
            self.record["blocked"] = path == "/key/block"
        else:
            raise AssertionError(path)

    def models(self, key):
        assert key == KEY and not self.record["blocked"]
        return set(self.record["models"])


class CustomerTests(unittest.TestCase):
    def setUp(self):
        self.vault = FakeVault()
        self.gateway = FakeGateway()

    def apply(self, customer=MEAL):
        return reconcile(customer, self.vault, self.gateway)

    def test_create_and_repeat(self):
        self.assertEqual(self.apply(), "registered")
        self.assertEqual(self.apply(), "unchanged")
        self.assertEqual(self.vault.keys, {"litellm-meal-api-key": KEY})
        self.assertEqual(self.gateway.writes, ["/key/generate"])
        self.assertEqual(self.gateway.record["key_alias"], "meal-api-dev")
        self.assertEqual(self.gateway.record["models"], ["qwen"])
        self.assertNotIn("/key/generate", self.gateway.record["allowed_routes"])

    def test_failed_registration_reuses_saved_value(self):
        with patch.object(self.gateway, "admin", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            self.apply()
        self.assertEqual(self.vault.keys[MEAL.secret], KEY)
        self.assertEqual(self.apply(), "registered")
        self.gateway.record = None  # gateway database rebuilt
        self.assertEqual(self.apply(), "registered")

    def test_update_block_and_reenable(self):
        disabled = replace(MEAL, enabled=False)
        self.assertEqual(self.apply(disabled), "absent (disabled)")
        self.assertFalse(self.vault.keys)
        self.apply()
        self.gateway.record["models"] = ["other"]
        self.assertEqual(self.apply(replace(MEAL, rpm=10)), "updated")
        self.assertEqual(self.gateway.record["rpm_limit"], 10)
        self.assertEqual(self.gateway.record["models"], ["qwen"])
        self.assertEqual(self.apply(disabled), "blocked")
        self.assertEqual(self.apply(disabled), "unchanged")
        self.assertEqual(self.apply(), "re-enabled")
        self.assertEqual(self.gateway.writes, ["/key/generate", "/key/update", "/key/block",
                                                "/key/update", "/key/unblock"])

    def test_refuse_orphan_alias_and_wrong_owner(self):
        self.apply()
        self.vault.keys.clear()
        with self.assertRaises(OnboardingError):
            self.apply()
        self.assertFalse(self.vault.keys)
        self.vault.keys[MEAL.secret] = KEY
        self.gateway.record["key_alias"] = "unrelated"
        with self.assertRaises(OnboardingError):
            self.apply()
        self.assertEqual(self.gateway.writes, ["/key/generate"])

    def test_refuse_master_and_unexpected_access(self):
        self.vault.keys[MEAL.secret] = MASTER
        with self.assertRaises(OnboardingError):
            self.apply()
        self.assertFalse(self.gateway.writes)
        self.vault.keys.clear()
        with patch.object(self.gateway, "models", return_value={"qwen", "other"}), self.assertRaises(OnboardingError):
            self.apply()

    def test_reject_invalid_declarations(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "meal-api.yaml"
            valid = yaml.safe_dump({"customer": {"name": MEAL.name, "environment": "dev", "enabled": True,
                "models": ["qwen"], "limits": {"rpm": 60, "tpm": 10000}, "secretName": MEAL.secret}})
            path.write_text(valid)
            self.assertEqual(load_customers(path.parent), [MEAL])
            for bad in (valid.replace("rpm: 60", "rpm: true"), valid.replace("10000", "0"),
                        valid.replace("enabled: true", 'enabled: "false"'), valid.replace("qwen", "*"),
                        valid.replace("qwen", "unknown"), valid.replace("dev", "prod"),
                        valid.replace(MEAL.secret, "litellm-master-key"), valid + "  enabled: false\n",
                        valid + "  token: forbidden\n", valid.replace("meal-api", "master")):
                path.write_text(bad)
                with self.assertRaises(OnboardingError):
                    load_customers(path.parent)

    def test_identity_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = yaml.safe_load(Path("config/customers/meal-api.yaml").read_text())
            (root / "meal-api.yaml").write_text(yaml.safe_dump(data))
            data["customer"].update(name="other", secretName="litellm-other-key")
            other = root / "other.yaml"
            other.write_text(yaml.safe_dump(data))
            with self.assertRaises(OnboardingError):
                load_customers(root)
            data["customer"]["authentication"]["tenantId"] = "invalid"
            other.write_text(yaml.safe_dump(data))
            with self.assertRaises(OnboardingError):
                load_customers(root)

    def test_identity_registry(self):
        records = [{"name": "meal-api", "tenant": "tenant", "client": "client", "models": ["qwen"]}]
        with patch.object(Vault, "command", return_value="[]") as command:
            vault = Vault("test")
            vault.publish_identities(records)
            args = command.call_args.args
            value = args[args.index("--value") + 1]
            record, = json.loads(value)
            self.assertEqual(set(record), {"name", "tenant", "client", "models"})
            self.assertEqual(record["name"], "meal-api")
            vault.names.add("litellm-workload-identities")
            command.reset_mock()
            command.return_value = json.dumps({"attributes": {"enabled": True},
                "tags": {"owner": "gateway-onboarding"}, "value": value})
            vault.publish_identities(records)
            command.assert_called_once_with("show", "--name", "litellm-workload-identities")

    def test_pipeline_separation(self):
        pipeline = yaml.safe_load(Path("pipelines/customer-onboarding.yml").read_text())
        images = yaml.safe_load(Path("pipelines/gateway-images.yml").read_text())
        for trigger in ("pr", "trigger"):
            self.assertIn("config/customers/**", pipeline[trigger]["paths"]["include"])
            self.assertIn("config/customers/**", images[trigger]["paths"]["exclude"])
        self.assertEqual(pipeline["stages"][1]["lockBehavior"], "sequential")
        self.assertIn("refs/heads/main", pipeline["stages"][1]["condition"])
        self.assertIn("PullRequest", pipeline["stages"][1]["condition"])
        self.assertNotIn("AzureCLI@", str(pipeline["stages"][0]))


class IdentityResolutionTests(unittest.TestCase):
    def setUp(self):
        scope = yaml.safe_load(Path("environments/dev/variables.yml").read_text())["variables"]
        self.tenant = scope["identityTenantId"]
        self.subscription = scope["identitySubscriptionId"]
        self.group = scope["identityResourceGroup"]
        self.customer = replace(MEAL, managed_identity_name="id-aks-ai-labs-dev-meal-api")
        self.account = {"tenantId": self.tenant, "id": self.subscription}
        self.resource = {"tenantId": self.tenant, "clientId": "11111111-2222-3333-4444-555555555555",
                         "principalId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                         "id": f"/subscriptions/{self.subscription}/resourceGroups/{self.group}/providers/"
                               "Microsoft.ManagedIdentity/userAssignedIdentities/id-aks-ai-labs-dev-meal-api"}
        self.lookup = self.enterContext(patch("pipelines.customers.onboard.azure_metadata"))

    def test_recreation_refreshes_client_id(self):
        for client in (self.resource["clientId"], "12345678-1111-2222-3333-123456789abc"):
            self.lookup.side_effect = [self.account, dict(self.resource, clientId=client)]
            records = resolve_identities([self.customer])
            self.lookup.assert_called_with("identity", "show", "--subscription", self.subscription,
                                            "--resource-group", self.group, "--name",
                                            self.customer.managed_identity_name)
            self.assertEqual(records, [{"name": "meal-api", "client": client, "tenant": self.tenant,
                                        "models": ["qwen"]}])

    def test_reject_account_or_identity_before_vault_access(self):
        for account, item in [(dict(self.account, tenantId="other"), self.resource),
                              (dict(self.account, id="other"), self.resource),
                              (self.account, dict(self.resource, tenantId="other")),
                              (self.account, dict(self.resource, id="other")),
                              (self.account, dict(self.resource, clientId=None)),
                              (self.account, OnboardingError("Identity missing"))]:
            self.lookup.side_effect = [account, item]
            with patch("sys.argv", ["onboard", "--apply", "--registry", "dev", "--vault",
                                    "kv-gateway-0123456789"]), patch("pipelines.customers.onboard.Vault") as vault:
                with self.assertRaises(OnboardingError):
                    main()
                vault.assert_not_called()

    def test_duplicate_client_id(self):
        other = replace(self.customer, name="other", managed_identity_name="id-other")
        self.lookup.side_effect = [self.account, self.resource,
                                   dict(self.resource, id=self.resource["id"].rsplit("/", 1)[0] + "/id-other")]
        with self.assertRaisesRegex(OnboardingError, "duplicate client ID"):
            resolve_identities([self.customer, other])

    def test_disabled_workloads_need_no_lookup(self):
        self.lookup.return_value = self.account
        self.assertEqual(resolve_identities([replace(self.customer, enabled=False), MEAL]), [])
        self.lookup.assert_called_once_with("account", "show")


class AdapterTests(unittest.TestCase):
    def test_vault_writes_by_file_and_cleans_up(self):
        paths = []
        def cli(args, **kwargs):
            if args[3] == "list":
                return "[]"
            if args[3] == "set":
                self.assertNotIn("--value", args)
                paths.append(Path(args[args.index("--file") + 1]))
                self.assertTrue(paths[0].read_text().startswith("sk-"))
                return ""
            return json.dumps({"value": KEY, "tags": {"owner": "gateway-onboarding"},
                               "attributes": {"enabled": True}})
        with patch("subprocess.check_output", side_effect=cli):
            vault = Vault("test")
            self.assertEqual(vault.create(MEAL.secret), KEY)
            self.assertFalse(paths[0].exists())

    def test_reject_unmanaged_or_disabled_secret(self):
        for attributes in ({"enabled": True}, {"enabled": False}):
            with patch("subprocess.check_output", side_effect=[json.dumps([MEAL.secret]), json.dumps({
                    "value": KEY, "attributes": attributes})]), self.assertRaises(OnboardingError):
                Vault("test").read(MEAL.secret)

    def test_http_redaction_and_tunnel_cleanup(self):
        with patch("subprocess.Popen") as popen, patch("http.client.HTTPConnection") as conn:
            proc = popen.return_value.__enter__.return_value
            proc.stdout = io.StringIO("Forwarding from 127.0.0.1:41234 -> 4000\n")
            response = conn.return_value.getresponse.return_value
            response.status = 302
            response.read.return_value = KEY.encode()
            with self.assertRaises(OnboardingError) as error, tunnel("litellm-test") as port:
                Gateway(port, MASTER).models(KEY)
            self.assertNotIn(KEY, str(error.exception))
            conn.assert_called_once_with("127.0.0.1", 41234, timeout=30)
            response.read.assert_not_called()
            proc.terminate.assert_called_once()

    def test_select_ready_gateway(self):
        image = "dev.azurecr.io/gateway/litellm@sha256:" + "a" * 64
        pods = [{"metadata": {"name": name}, "spec": {"containers": [{"name": "litellm", "image": ref}]},
                 "status": {"containerStatuses": [{"name": "litellm", "ready": ready}]}}
                for name, ready, ref in [("wrong", True, "other"), ("starting", False, image), ("live", True, image)]]
        pods[-1]["spec"]["containers"].insert(0, {"name": "auth-proxy", "image": image})
        with patch("subprocess.check_output", return_value=json.dumps({"items": pods})):
            self.assertEqual(select_pod("dev"), "live")
            with self.assertRaises(OnboardingError):
                select_pod("wrong")
