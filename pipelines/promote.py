"""Promote only a verified gateway manifest digest from this build."""
import os
from pathlib import Path
import re
import subprocess
import sys

import yaml


def promote(release, app, registry, commit):
    source, image = release.read_text().splitlines()
    repo = f"{registry}.azurecr.io/gateway/litellm"
    if source != f"SOURCE_COMMIT={commit}" or not re.fullmatch(
        rf"GATEWAY_IMAGE={re.escape(repo)}@sha256:[0-9a-f]{{64}}", image
    ):
        raise ValueError("Unexpected gateway release or source commit")
    ref = image.split("=", 1)[1]
    manifest = app / "deployment.yaml"
    kustomization = app / "kustomization.yaml"
    config = kustomization.read_text()
    if not manifest.exists():
        if "../acceptance" not in yaml.safe_load(config)["resources"]:
            raise ValueError("Unrecognized gateway bootstrap layout")
        template = Path(__file__).with_name("deployment.yaml").read_text()
        manifest.write_text(template.replace("GATEWAY_IMAGE", ref))
        kustomization.write_text(config.replace("resources:\n", "resources:\n  - deployment.yaml\n", 1))
    else:
        text, count = re.subn(
            rf"(?m)^( +image: ){re.escape(repo)}@sha256:[0-9a-f]{{64}}$",
            lambda m: m[1] + ref, manifest.read_text()
        )
        if count != 1:
            raise ValueError("Expected one pinned LiteLLM image")
        manifest.write_text(text)

    rendered = subprocess.check_output(["kubectl", "kustomize", str(app)])
    deployment, = [d for d in yaml.safe_load_all(rendered)
                   if d["kind"] == "Deployment" and d["metadata"]["name"] == "litellm"]
    containers = deployment["spec"]["template"]["spec"]["containers"]
    if [c["image"] for c in containers if c["name"] == "litellm"] != [ref]:
        raise ValueError("Rendered gateway digest does not match release")


if __name__ == "__main__":
    promote(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], os.environ["BUILD_SOURCEVERSION"])
