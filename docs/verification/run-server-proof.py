#!/usr/bin/env python3
"""Exercise deployed server KEM modules without network or production data."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT = Path(os.environ.get(
    "MAJAX_PUBLIC_VERIFICATION_DIR", "/share/majax/volumes/public-verification"
)) / "server-module-proof.json"
CONTAINER = "majax-majax-api-1"
CLI = "/share/majax/app/majax-api/bin/mlkem-cli"


def docker(*args: str, input_bytes: bytes | None = None) -> bytes:
    result = subprocess.run(
        ["/usr/bin/docker", *args], input=input_bytes, capture_output=True,
        timeout=120, check=False,
    )
    if result.returncode:
        raise RuntimeError(f"docker command failed ({result.returncode})")
    return result.stdout


def main() -> None:
    harness = (ROOT / "verify-server-domains.cjs").read_bytes()
    image = docker("inspect", CONTAINER, "--format", "{{.Image}}").decode().strip()
    if not image.startswith("sha256:") or len(image) != 71:
        raise RuntimeError("running API image digest unavailable")
    if not Path(CLI).is_file():
        raise RuntimeError("native KEM binary unavailable")

    raw = docker(
        "run", "--rm", "--network", "none", "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--memory", "256m",
        "--cpus", "0.5", "--pids-limit", "64",
        "--mount", f"type=bind,src={CLI},dst=/usr/local/bin/mlkem-cli,readonly",
        "--entrypoint", "node", "-i", image, "-",
        input_bytes=harness,
    )
    proof = json.loads(raw)
    if proof.get("result") != "PASS":
        raise RuntimeError("module proof did not pass")
    expected = {"messages", "voice", "media", "identity"}
    if {item.get("domain") for item in proof.get("domains", [])} != expected:
        raise RuntimeError("module proof domain set is incomplete")
    if any(item.get("result") != "PASS" for item in proof["domains"]):
        raise RuntimeError("module proof contains a failure")

    document = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "running_api_image_sha256": image.removeprefix("sha256:"),
        "harness_sha256": hashlib.sha256(harness).hexdigest(),
        "proof": proof,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=OUTPUT.parent, prefix=".server-proof-",
        delete=False,
    ) as temporary:
        json.dump(document, temporary, ensure_ascii=False, separators=(",", ":"))
        temporary.write("\n")
        staged = Path(temporary.name)
    try:
        os.chmod(staged, 0o644)
        os.replace(staged, OUTPUT)
    finally:
        staged.unlink(missing_ok=True)
    print("Server module proof passed; four domains, synthetic data only")


if __name__ == "__main__":
    main()
