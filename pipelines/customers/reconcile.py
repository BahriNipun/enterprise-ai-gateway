"""Desired-state validation and reconciliation for LiteLLM application keys."""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

import yaml


class OnboardingError(Exception):
    """Only raise with a safe diagnostic. Never include secret material."""


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise OnboardingError("Duplicate customer YAML field")
        return mapping


@dataclass(frozen=True)
class Customer:
    name: str
    enabled: bool
    models: tuple[str, ...]
    rpm: int
    tpm: int
    managed_identity_name: str | None = None

    @property
    def alias(self):
        return f"{self.name}-dev"

    @property
    def secret(self):
        return f"litellm-{self.name}-key"

    @property
    def policy(self):
        return {"models": list(self.models), "rpm_limit": self.rpm, "tpm_limit": self.tpm,
                "allowed_routes": ["/chat/completions", "/v1/chat/completions", "/models", "/v1/models"]}


def load_customers(directory=Path("config/customers")):
    customers = []
    for path in sorted(directory.iterdir()):
        try:
            if path.is_symlink() or path.suffix != ".yaml" or not path.is_file():
                raise ValueError()
            doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueLoader)
            c = doc["customer"]
            limits = c["limits"]
            if (set(doc) != {"customer"} or
                    set(c) - {"authentication"} != {"name", "environment", "enabled", "models", "limits", "secretName"} or
                    set(limits) != {"rpm", "tpm"} or c["environment"] != "dev" or
                    not re.fullmatch(r"[a-z][a-z0-9-]{0,48}[a-z0-9]", c["name"]) or
                    path.stem != c["name"] or c["name"] == "master" or
                    type(c["enabled"]) is not bool or not isinstance(c["models"], list) or
                    not c["models"] or len(set(c["models"])) != len(c["models"]) or
                    not set(c["models"]) <= {"qwen"} or
                    any(type(v) is not int or not 1 <= v <= 2147483647 for v in limits.values())):
                raise ValueError()
            identity_name = None
            if "authentication" in c:
                auth = c["authentication"]
                if (set(auth) != {"type", "managedIdentityName"} or
                        auth["type"] != "entra-workload-identity"):
                    raise ValueError()
                identity_name = auth["managedIdentityName"]
                if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{2,127}", identity_name) or
                        any((other.managed_identity_name or "").lower() == identity_name.lower()
                            for other in customers)):
                    raise ValueError()
            customer = Customer(c["name"], c["enabled"], tuple(c["models"]), limits["rpm"], limits["tpm"],
                                identity_name)
            if customer.secret != c["secretName"]:
                raise ValueError()
            customers.append(customer)
        except (KeyError, TypeError, ValueError, yaml.YAMLError, OnboardingError):
            raise OnboardingError(f"Invalid customer declaration: {path.name}") from None
    if not customers:
        raise OnboardingError("No customer declarations found")
    return customers


def reconcile(customer, vault, gateway):
    """Re-read state after writes and never silently adopt another customer's key."""
    alias = customer.alias
    key = vault.read(customer.secret)
    new_secret = key is None
    if new_secret:
        if gateway.info(key_aliases=[alias]):
            raise OnboardingError("Alias already exists without its vault key. Restore the original secret.")
        if not customer.enabled:
            return "absent (disabled)"
        key = vault.create(customer.secret)

    if key == gateway.master:
        raise OnboardingError("Refusing to use administrator credentials as a customer key")
    fingerprint = hashlib.sha256(key.encode("ascii")).hexdigest()

    def lookup():
        records = gateway.info(keys=[fingerprint])
        if not records:
            return None
        if len(records) != 1 or records[0].get("key_alias") != alias:
            raise OnboardingError("Vault key ownership does not match the declared alias")
        return records[0]

    def changes(record):
        delta = {}
        for field, expected in customer.policy.items():
            current = record.get(field)
            if isinstance(expected, list):
                if sorted(current or []) == sorted(expected):
                    continue
            elif current == expected:
                continue
            delta[field] = expected
        return delta

    record = lookup()
    action = "unchanged"
    if record is None:
        if not new_secret and gateway.info(key_aliases=[alias]):
            raise OnboardingError("A different key already owns this alias")
        if not customer.enabled:
            return "absent (disabled)"
        gateway.admin("/key/generate", dict(customer.policy, key=key, key_alias=alias))
        action = "registered"
    elif not customer.enabled:
        if not record.get("blocked"):
            gateway.admin("/key/block", {"key": fingerprint})
            action = "blocked"
    else:
        delta = changes(record)
        if delta:
            gateway.admin("/key/update", dict(delta, key=fingerprint))
            action = "updated"
        if record.get("blocked"):
            if delta:
                updated = lookup()
                if not updated or changes(updated):
                    raise OnboardingError("Policy update was not confirmed before re-enabling")
            gateway.admin("/key/unblock", {"key": fingerprint})
            action = "re-enabled"

    if action != "unchanged":
        record = lookup()
    expected_blocked = not customer.enabled
    if record is None or bool(record.get("blocked")) != expected_blocked:
        raise OnboardingError("Key registration or block state was not confirmed")
    if customer.enabled:
        if changes(record):
            raise OnboardingError("LiteLLM did not persist the requested policy")
        if gateway.models(key) != set(customer.models):
            raise OnboardingError("Customer model access differs from policy")
    return action
