import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from pipelines.promote import promote


class GatewayReleaseTests(unittest.TestCase):
    def test_config(self):
        config = yaml.safe_load(Path("config/litellm/config.yaml").read_text())
        models = {m["model_name"]: m["litellm_params"] for m in config["model_list"]}
        self.assertEqual(models["qwen"], {
            "model": "openai/qwen", "api_base": "os.environ/QWEN_API_BASE",
            "api_key": "os.environ/QWEN_API_KEY",
        })
        self.assertIn("azure-chat", models)
        self.assertEqual(config["general_settings"]["master_key"], "os.environ/LITELLM_MASTER_KEY")
        self.assertIn("src.guardrails.guardrail_hook.guardrail_hook",
                      config["litellm_settings"]["callbacks"])

    def test_release_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory)
            release = app / "images.env"
            for ref, commit in [
                ("dev.azurecr.io/gateway/litellm:latest", "current"),
                ("other.azurecr.io/gateway/litellm@sha256:" + "a"*64, "current"),
                ("dev.azurecr.io/gateway/litellm@sha256:" + "a"*64, "stale"),
            ]:
                release.write_text(f"SOURCE_COMMIT={commit}\nGATEWAY_IMAGE={ref}\n")
                with self.assertRaises(ValueError):
                    promote(release, app, "dev", "current")

    def test_bootstrap_and_update(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory)
            config = app / "kustomization.yaml"
            config.write_text("resources:\n  - ../acceptance\n")
            manifest = app / "deployment.yaml"
            release = app / "images.env"
            for digit in "abb":
                ref = "dev.azurecr.io/gateway/litellm@sha256:" + digit*64
                release.write_text(f"SOURCE_COMMIT=current\nGATEWAY_IMAGE={ref}\n")
                with patch("pipelines.promote.subprocess.check_output",
                           side_effect=lambda _: manifest.read_bytes()):
                    promote(release, app, "dev", "current")
                self.assertIn(ref, manifest.read_text())
                self.assertEqual(yaml.safe_load(config.read_text())["resources"],
                                 ["deployment.yaml", "../acceptance"])
                if digit == "a":
                    manifest.write_text(manifest.read_text().replace("replicas: 0", "replicas: 1"))
            self.assertIn("replicas: 1", manifest.read_text())
