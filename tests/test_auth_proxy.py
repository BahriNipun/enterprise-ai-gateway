import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from src.auth_proxy import Entra, create_app


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch("src.auth_proxy.MOUNT", self.root))
        self.tenant = "a"*8 + "-1111-2222-3333-" + "a"*12
        self.client = "meal-client"
        self.auth = Entra(self.tenant, "bbbbbbbb-1111-2222-3333-bbbbbbbbbbbb")
        self.auth.keys = Mock()
        self.auth.keys.get_signing_key_from_jwt.return_value.key = self.key.public_key()
        self.file = self.root / "litellm-meal-api-key"
        self.file.write_text("sk-" + "x"*30)
        self.registry = self.root / "litellm-workload-identities"
        self.registry.write_text(json.dumps([{"name": "meal-api", "tenant": self.tenant,
            "client": self.client, "models": ["qwen"]}]))
        self.calls = []
        def upstream(request):
            self.calls.append(request)
            return httpx.Response(200, json={"choices": []})
        transport = httpx.AsyncClient(base_url="http://127.0.0.1:4000", transport=httpx.MockTransport(upstream))
        self.api = self.enterContext(TestClient(create_app(self.auth.verify, transport)))
        self.body = {"model": "qwen", "messages": []}

    def post(self, **changes):
        now = int(time.time())
        claims = dict(iss=self.auth.issuer, aud=self.auth.audience, iat=now, nbf=now, exp=now+120,
                      idtyp="app", ver="2.0", tid=self.tenant, azp=self.client)
        token = jwt.encode({**claims, **changes}, self.key, algorithm="RS256", headers={"kid":"local"})
        return self.api.post("/v1/chat/completions", json=self.body,
                             headers={"Authorization":"Bearer "+token, "X-Customer-ID":"admin"})

    def test_translation_and_rotation(self):
        for char in "xy":
            key = "sk-" + char*30
            self.file.write_text(key)
            self.assertEqual(self.post().status_code, 200)
            h = self.calls[-1].headers
            self.assertEqual(h["authorization"], "Bearer "+key)
            self.assertNotIn("x-customer-id", h)
            self.assertEqual(h["x-application-name"], "meal-api")
        self.registry.write_text("[]")
        self.assertEqual(self.post().status_code, 403)

    def test_bad_tokens(self):
        for change in (dict(iss="other"), dict(tid="other"), dict(aud="other"), dict(exp=1),
                       dict(scp="user"), dict(idtyp="user"), dict(ver="1.0")):
            self.assertEqual(self.post(**change).status_code, 401)
        self.assertEqual(self.post(azp="unknown").status_code, 403)
        self.auth.keys.get_signing_key_from_jwt.return_value.key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048).public_key()
        self.assertEqual(self.post().status_code, 401)
        self.assertFalse(self.calls)

    def test_closed_routes_and_missing_secrets(self):
        self.assertEqual(self.api.post("/key/generate").status_code, 404)
        self.assertEqual(self.api.post("/v1/chat/completions").status_code, 401)
        self.body["model"] = "azure-chat"
        self.assertEqual(self.post().status_code, 403)
        self.body["model"] = "qwen"
        self.body["api_base"] = "https://example.invalid"
        self.assertEqual(self.post().status_code, 400)
        del self.body["api_base"]
        self.file.unlink()
        self.assertEqual(self.post().status_code, 503)
        self.assertFalse(self.calls)
