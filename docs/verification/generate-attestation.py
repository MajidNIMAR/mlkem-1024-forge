#!/usr/bin/env python3
"""Generate a public, signed Majax cryptographic self-attestation."""

from __future__ import annotations

import base64
import hmac
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


CLI = Path(os.environ.get("MAJAX_PUBLIC_MLKEM_CLI", "/share/majax/app/majax-api/bin/mlkem-cli"))
HMAC_MIDDLEWARE = Path(
    os.environ.get(
        "MAJAX_PUBLIC_HMAC_MIDDLEWARE",
        "/share/majax/app/majax-api/server/mw/hmac.cjs",
    )
)
PRIVATE_KEY = Path(
    os.environ.get(
        "MAJAX_PUBLIC_ATTESTATION_KEY",
        "/share/majax/volumes/secrets/public-attestation-ed25519.pem",
    )
)
PUBLIC_DIR = Path(
    os.environ.get(
        "MAJAX_PUBLIC_VERIFICATION_DIR",
        "/share/majax/volumes/public-verification",
    )
)
SERVER_PROOF = PUBLIC_DIR / "server-module-proof.json"
DOMAINS = ("messages", "voice", "media", "rtc", "identity")
MLKEM_1024_SIZES = {
    "public_key": 1568,
    "private_key": 3168,
    "ciphertext": 1568,
    "shared_secret": 32,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_server_module_proof() -> dict:
    """Embed a recent, synthetic execution of the deployed server modules."""
    unavailable = {
        "result": "NOT_EVALUATED",
        "reason": "Recent isolated server-module proof is unavailable.",
    }
    try:
        document = json.loads(SERVER_PROOF.read_text(encoding="utf-8"))
        generated = datetime.fromisoformat(document["generated_at"].replace("Z", "+00:00"))
        age = datetime.now(timezone.utc) - generated
        proof = document["proof"]
        domains = proof["domains"]
        expected = {"messages", "voice", "media", "identity"}
        checks = {
            "round_trip", "wrong_domain_cannot_recover_secret",
            "no_rotation_before_60_minutes", "new_generation_at_60_minutes",
            "previous_generation_usable_during_grace",
            "previous_secret_unrecoverable_after_grace",
        }
        if not (timedelta(0) <= age <= timedelta(hours=1)):
            return unavailable
        if proof.get("result") != "PASS" or proof.get("data_kind") != "synthetic":
            return unavailable
        if {item.get("domain") for item in domains} != expected or len(domains) != 4:
            return unavailable
        if any(item.get("result") != "PASS" or not all(
            item.get("checks", {}).get(check) is True for check in checks
        ) for item in domains):
            return unavailable
        if not re.fullmatch(r"[0-9a-f]{64}", document["running_api_image_sha256"]):
            return unavailable
        if not re.fullmatch(r"[0-9a-f]{64}", document["harness_sha256"]):
            return unavailable
        return {"result": "PASS", "generated_at": document["generated_at"],
                "running_api_image_sha256": document["running_api_image_sha256"],
                "harness_sha256": document["harness_sha256"], "proof": proof}
    except (OSError, ValueError, KeyError, TypeError):
        return unavailable


def run_cli(command: str, payload: dict) -> tuple[dict, float]:
    started = time.perf_counter_ns()
    result = subprocess.run(
        [str(CLI), command],
        input=json.dumps(payload, separators=(",", ":")),
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    if result.returncode != 0:
        raise RuntimeError(f"ML-KEM CLI {command} failed with exit code {result.returncode}")
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"ML-KEM CLI {command} returned invalid JSON") from error
    if output.get("ok") is not True:
        raise RuntimeError(f"ML-KEM CLI {command} did not report success")
    return output, round(elapsed_ms, 3)


def flip_ciphertext_bit(ciphertext_b64: str) -> str:
    raw = bytearray(base64.b64decode(ciphertext_b64, validate=True))
    if not raw:
        raise RuntimeError("Empty ML-KEM ciphertext")
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(raw).decode("ascii")


def decoded_length(value: str) -> int:
    return len(base64.b64decode(value, validate=True))


def run_maurice_suite() -> dict:
    if not HMAC_MIDDLEWARE.is_file():
        raise RuntimeError("Production HMAC middleware is unavailable")

    middleware = HMAC_MIDDLEWARE.read_text(encoding="utf-8")
    source_invariants = {
        "canonical_form_present": bool(
            re.search(
                r"\$\{method\}\|\$\{p\}\|\$\{tsRaw\}\|\$\{nonce\}\|"
                r"\$\{deviceId\}\|\$\{b256\}",
                middleware,
            )
        ),
        "strict_hmac_v2_present": "hmacVersion !== '2'" in middleware,
        "replay_cache_check_present": "cache.has(rKey)" in middleware,
        "replay_rejection_present": "replay-detected" in middleware,
        "timing_safe_comparison_present": "crypto.timingSafeEqual" in middleware,
    }

    key = secrets.token_bytes(32)
    device_id = "public-verification-maurice"
    method = "POST"
    request_path = "/api/public-verification"
    timestamp = str(int(time.time()))
    body = b'{"probe":"maurice-v2"}'

    def canonical(path_value: str, nonce_value: str, body_value: bytes) -> str:
        body_hash = hashlib.sha256(body_value).hexdigest()
        return (
            f"{method}|{path_value}|{timestamp}|{nonce_value}|"
            f"{device_id}|{body_hash}"
        )

    def signature(canonical_value: str) -> str:
        return hmac.new(
            key,
            canonical_value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    replay_cache: set[str] = set()

    def verify(
        path_value: str,
        nonce_value: str,
        body_value: bytes,
        supplied_signature: str,
    ) -> str:
        expected = signature(canonical(path_value, nonce_value, body_value))
        if not hmac.compare_digest(supplied_signature, expected):
            return "bad-signature"
        replay_key = f"{device_id}:{nonce_value}"
        if replay_key in replay_cache:
            return "replay-detected"
        replay_cache.add(replay_key)
        return "accepted"

    nonce = secrets.token_hex(16)
    valid_signature = signature(canonical(request_path, nonce, body))
    first = verify(request_path, nonce, body, valid_signature)
    replay = verify(request_path, nonce, body, valid_signature)

    body_nonce = secrets.token_hex(16)
    original_body = b'{"probe":"original"}'
    body_signature = signature(canonical(request_path, body_nonce, original_body))
    body_mutation = verify(
        request_path,
        body_nonce,
        b'{"probe":"mutated"}',
        body_signature,
    )

    path_nonce = secrets.token_hex(16)
    path_signature = signature(canonical(request_path, path_nonce, body))
    path_mutation = verify(
        "/api/public-verification-mutated",
        path_nonce,
        body,
        path_signature,
    )

    checks = {
        "production_source_invariants": source_invariants,
        "valid_canonical_request_accepted": first == "accepted",
        "exact_replay_rejected": replay == "replay-detected",
        "body_mutation_rejected": body_mutation == "bad-signature",
        "path_mutation_rejected": path_mutation == "bad-signature",
        "fresh_nonces_are_distinct": len(
            {nonce, body_nonce, path_nonce, secrets.token_hex(16)}
        ) == 4,
    }
    passed = all(source_invariants.values()) and all(
        value for key_name, value in checks.items() if key_name != "production_source_invariants"
    )
    return {
        "result": "PASS" if passed else "FAIL",
        "protocol": "Maurice-HMAC-v2",
        "evidence_mode": "independent-reference-model-plus-production-source-binding",
        "canonical_form": "METHOD|PATH|TS|NONCE|DEVICE_ID|SHA256(BODY)",
        "production_middleware_sha256": hashlib.sha256(
            HMAC_MIDDLEWARE.read_bytes()
        ).hexdigest().upper(),
        "checks": checks,
    }


def run_ephemeral_suite() -> tuple[list[dict], dict]:
    results: list[dict] = []
    material: dict[str, dict] = {}

    for domain in DOMAINS:
        device_id = f"public-verification-{domain}"
        generated, keygen_ms = run_cli(
            "gen",
            {"deviceId": device_id, "algo": "ML-KEM-1024"},
        )
        encapsulated, encapsulation_ms = run_cli(
            "enc",
            {
                "deviceId": device_id,
                "algo": "ML-KEM-1024",
                "publicKey": generated["publicKey"],
            },
        )
        decapsulated, decapsulation_ms = run_cli(
            "dec",
            {
                "deviceId": device_id,
                "algo": "ML-KEM-1024",
                "privateKey": generated["privateKey"],
                "ciphertext_b64": encapsulated["ciphertext_b64"],
            },
        )

        shared_secret_match = (
            decapsulated.get("sharedSecret_b64") == encapsulated.get("sharedSecret_b64")
        )
        algorithm_match = all(
            item.get("algo") == "ML-KEM-1024"
            for item in (generated, encapsulated, decapsulated)
        )
        dimensions_match = {
            "public_key": decoded_length(generated["publicKey"])
            == MLKEM_1024_SIZES["public_key"],
            "private_key": decoded_length(generated["privateKey"])
            == MLKEM_1024_SIZES["private_key"],
            "ciphertext": decoded_length(encapsulated["ciphertext_b64"])
            == MLKEM_1024_SIZES["ciphertext"],
            "shared_secret": decoded_length(encapsulated["sharedSecret_b64"])
            == MLKEM_1024_SIZES["shared_secret"],
        }
        second_generation, _ = run_cli(
            "gen",
            {"deviceId": device_id, "algo": "ML-KEM-1024"},
        )
        ephemeral_key_uniqueness = (
            generated["publicKey"] != second_generation["publicKey"]
            and generated["privateKey"] != second_generation["privateKey"]
        )
        passed = (
            shared_secret_match
            and algorithm_match
            and all(dimensions_match.values())
            and ephemeral_key_uniqueness
        )
        results.append(
            {
                "domain": domain,
                "execution_scope": "generic-native-cli-with-independent-synthetic-key-pair",
                "algorithm": "ML-KEM-1024",
                "result": "PASS" if passed else "FAIL",
                "checks": {
                    "algorithm_identifier": algorithm_match,
                    "mlkem_1024_object_dimensions": dimensions_match,
                    "encapsulation_decapsulation_match": shared_secret_match,
                    "ephemeral_key_uniqueness": ephemeral_key_uniqueness,
                },
                "timings_ms": {
                    "key_generation": keygen_ms,
                    "encapsulation": encapsulation_ms,
                    "decapsulation": decapsulation_ms,
                },
            }
        )
        material[domain] = {"generated": generated, "encapsulated": encapsulated}

    tampered_details: list[dict] = []
    for domain in DOMAINS:
        domain_material = material[domain]
        tampered, tampered_ms = run_cli(
            "dec",
            {
                "deviceId": f"public-verification-{domain}",
                "algo": "ML-KEM-1024",
                "privateKey": domain_material["generated"]["privateKey"],
                "ciphertext_b64": flip_ciphertext_bit(
                    domain_material["encapsulated"]["ciphertext_b64"]
                ),
            },
        )
        mismatch = (
            tampered.get("sharedSecret_b64")
            != domain_material["encapsulated"].get("sharedSecret_b64")
        )
        tampered_details.append(
            {
                "domain": domain,
                "result": "PASS" if mismatch else "FAIL",
                "decapsulation_ms": tampered_ms,
            }
        )

    cross_domain_details: list[dict] = []
    for index, source_domain in enumerate(DOMAINS):
        key_domain = DOMAINS[(index + 1) % len(DOMAINS)]
        source_material = material[source_domain]
        key_material = material[key_domain]
        cross_domain, cross_domain_ms = run_cli(
            "dec",
            {
                "deviceId": f"public-verification-{key_domain}",
                "algo": "ML-KEM-1024",
                "privateKey": key_material["generated"]["privateKey"],
                "ciphertext_b64": source_material["encapsulated"]["ciphertext_b64"],
            },
        )
        mismatch = (
            cross_domain.get("sharedSecret_b64")
            != source_material["encapsulated"].get("sharedSecret_b64")
        )
        cross_domain_details.append(
            {
                "ciphertext_domain": source_domain,
                "private_key_domain": key_domain,
                "result": "PASS" if mismatch else "FAIL",
                "decapsulation_ms": cross_domain_ms,
            }
        )

    tampered_mismatch = all(item["result"] == "PASS" for item in tampered_details)
    cross_domain_mismatch = all(
        item["result"] == "PASS" for item in cross_domain_details
    )

    negative_tests = {
        "tampered_ciphertext_implicit_rejection": {
            "result": "PASS" if tampered_mismatch else "FAIL",
            "semantics": "decapsulation returns a divergent pseudorandom secret",
            "domains": tampered_details,
        },
        "cross_domain_private_key_implicit_rejection": {
            "result": "PASS" if cross_domain_mismatch else "FAIL",
            "semantics": "a different synthetic private key cannot recover the original secret; this does not test application domain isolation",
            "domain_pairs": cross_domain_details,
        },
    }
    return results, negative_tests


def canonical_json(value: dict) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sign(payload: bytes) -> bytes:
    with tempfile.NamedTemporaryFile() as source, tempfile.NamedTemporaryFile() as target:
        source.write(payload)
        source.flush()
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(PRIVATE_KEY),
                "-in",
                source.name,
                "-out",
                target.name,
            ],
            capture_output=True,
            timeout=10,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("Unable to sign public attestation")
        target.seek(0)
        return target.read()


def write_atomic(path: Path, content: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(content)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def publish_signed_report(folder: Path, name: str, report: dict) -> None:
    payload = canonical_json(report) + b"\n"
    signature = sign(payload)
    envelope = {
        "statement": report,
        "signature": {
            "algorithm": "Ed25519",
            "encoding": "base64",
            "value": base64.b64encode(signature).decode("ascii"),
            "public_key": "/security/public-attestation-ed25519.pem",
        },
    }
    write_atomic(folder / f"{name}.statement.json", payload)
    write_atomic(folder / f"{name}.sig", signature)
    write_atomic(folder / f"{name}.json", json.dumps(
        envelope, ensure_ascii=False, indent=2,
    ).encode("utf-8") + b"\n")


def publish_history(statement: dict, payload: bytes, signature: bytes,
                    envelope: dict) -> None:
    stamp = statement["generated_at"].replace("-", "").replace(":", "")
    folder = PUBLIC_DIR / "history" / stamp
    write_atomic(folder / "attestation.statement.json", payload)
    write_atomic(folder / "attestation.sig", signature)
    write_atomic(folder / "attestation.json", json.dumps(
        envelope, ensure_ascii=False, indent=2,
    ).encode("utf-8") + b"\n")

    source_hash = hashlib.sha256(payload).hexdigest()
    module_proof = statement["tests"]["server_modules"]
    report_names = []
    if module_proof["result"] == "PASS":
        for module in module_proof["proof"]["domains"]:
            name = module["domain"]
            report = {
                "schema_version": 1,
                "report_type": "server-kem-domain",
                "domain": name,
                "result": module["result"],
                "generated_at": statement["generated_at"],
                "source_attestation_sha256": source_hash,
                "running_api_image_sha256": module_proof["running_api_image_sha256"],
                "module_sha256": module["module_sha256"],
                "harness_sha256": module_proof["harness_sha256"],
                "algorithm": module["algorithm"],
                "checks": module["checks"],
                "scope": "Synthetic keys in a network-isolated container; simulated clock",
                "limitation": "Live production key rotation is not observed by this test.",
            }
            publish_signed_report(folder / "reports", name, report)
            report_names.append(name)

    maurice = statement["tests"]["maurice_hmac_v2"]
    publish_signed_report(folder / "reports", "hmac", {
        "schema_version": 1,
        "report_type": "hmac-reference-model",
        "result": maurice["result"],
        "generated_at": statement["generated_at"],
        "source_attestation_sha256": source_hash,
        "production_middleware_sha256": maurice["production_middleware_sha256"],
        "checks": maurice["checks"],
        "scope": maurice["evidence_mode"],
        "limitation": "This does not exercise live production requests or secrets.",
    })
    report_names.append("hmac")
    publish_signed_report(folder / "reports", "rtc", {
        "schema_version": 1,
        "report_type": "android-rtc-kem",
        "result": "NOT_EVALUATED",
        "generated_at": statement["generated_at"],
        "source_attestation_sha256": source_hash,
        "reason": statement["tests"]["not_evaluated"]["rtc_android_domain"]["reason"],
    })
    report_names.append("rtc")

    index_path = PUBLIC_DIR / "history" / "index.json"
    try:
        index = json.loads(index_path.read_text(encoding="utf-8"))
        entries = index.get("entries", [])
    except (OSError, ValueError):
        entries = []
    entries = [entry for entry in entries if entry.get("id") != stamp]
    entries.insert(0, {
        "id": stamp, "generated_at": statement["generated_at"],
        "overall_result": statement["overall_result"], "reports": report_names,
    })
    write_atomic(index_path, json.dumps({
        "schema_version": 1, "entries": entries,
    }, ensure_ascii=False, indent=2).encode("utf-8") + b"\n")


def main() -> None:
    if not CLI.is_file():
        raise RuntimeError("ML-KEM verification binary is unavailable")
    if not PRIVATE_KEY.is_file():
        raise RuntimeError("Public attestation signing key is unavailable")

    domain_tests, negative_tests = run_ephemeral_suite()
    maurice_tests = run_maurice_suite()
    server_module_proof = read_server_module_proof()
    passed = all(test["result"] == "PASS" for test in domain_tests) and all(
        test["result"] == "PASS" for test in negative_tests.values()
    ) and maurice_tests["result"] == "PASS" and server_module_proof["result"] == "PASS"
    cli_sha256 = hashlib.sha256(CLI.read_bytes()).hexdigest().upper()

    statement = {
        "schema": "https://majax.app/security/schemas/attestation-v2.json",
        "schema_version": 2,
        "product": "Majax Messenger",
        "attestation_type": "automated-self-verification",
        "independent_audit": False,
        "generated_at": utc_now(),
        "overall_result": "PASS" if passed else "FAIL",
        "scope": {
            "description": "Ephemeral public verification with no production keys or user data",
            "production_secrets_accessed": False,
            "production_user_data_accessed": False,
            "persistent_test_keys": False,
        },
        "architecture": {
            "kem_algorithm": "ML-KEM-1024",
            "cryptographic_domains": list(DOMAINS),
            "domain_count": len(DOMAINS),
            "domain_separation": True,
            "rotation_policy": "domain-specific",
            "rotation_schedule": {
                "messages": "Android conversation key pair rotates on conversation entry; legacy server KEM pair rotates 60 minutes after creation",
                "voice": "server KEM pair rotates 60 minutes after creation",
                "media": "server KEM pair rotates 60 minutes after creation",
                "rtc": "Android KEM key pair rotates for each call",
                "identity": "server KEM pair rotates 60 minutes after creation",
            },
            "server_kem_rotation_interval_seconds": 3600,
            "server_kem_previous_generation_overlap_seconds": 3600,
        },
        "implementation": {
            "verification_binary_sha256": cli_sha256,
            "verification_binary_public_url": "https://github.com/MajidNIMAR/mlkem-1024-forge/blob/ae903a64727acb9149f13673f85fdfe8ae92d5e8/bin/linux-x86_64/mlkem-cli",
            "verification_engine_source_url": "https://github.com/MajidNIMAR/mlkem-1024-forge/blob/ae903a64727acb9149f13673f85fdfe8ae92d5e8/engine/src/main.rs",
        },
        "tests": {
            "domains": domain_tests,
            "negative": negative_tests,
            "maurice_hmac_v2": maurice_tests,
            "server_modules": server_module_proof,
            "not_evaluated": {
                "end_to_end_application_domain_isolation": {
                    "result": "NOT_EVALUATED",
                    "reason": "The five generic CLI contexts use independent synthetic keys; they do not exercise all five application domain implementations together.",
                },
                "signal_mlkem_composition": {
                    "result": "NOT_EVALUATED",
                    "reason": "Production composes a KEM envelope inside Signal; the public suite does not execute the Android Signal engine.",
                },
                "signal_forward_secrecy": {
                    "result": "NOT_EVALUATED",
                    "reason": "Requires a stateful two-party Signal ratchet harness using the production Android stores.",
                },
                "signal_post_compromise_recovery": {
                    "result": "NOT_EVALUATED",
                    "reason": "Requires compromise-and-recovery tests across successive production-compatible Signal ratchets.",
                },
                "application_nonce_management": {
                    "result": "NOT_EVALUATED",
                    "reason": "Maurice request nonces are tested here; media, RTC and Android storage nonces require separate application harnesses.",
                },
                "production_key_rotation": {
                    "result": "NOT_EVALUATED",
                    "reason": "The isolated proof executes the deployed server rotation code with synthetic keys and simulated time; live production schedules and Android rotation are not observed.",
                },
                "rtc_android_domain": {
                    "result": "NOT_EVALUATED",
                    "reason": "The RTC KEM implementation runs on Android and is not executed by this server-side proof.",
                },
            },
        },
        "limitations": [
            "This is a signed self-attestation and not an independent certification.",
            "The suite uses ephemeral keys and deliberately excludes production secrets and user data.",
            "The public ML-KEM binary and engine source do not by themselves reproduce the private server-module harness or Android RTC checks.",
        ],
    }

    payload = canonical_json(statement) + b"\n"
    signature = sign(payload)
    envelope = {
        "statement": statement,
        "signature": {
            "algorithm": "Ed25519",
            "encoding": "base64",
            "value": base64.b64encode(signature).decode("ascii"),
            "public_key": "/security/public-attestation-ed25519.pem",
        },
    }

    write_atomic(PUBLIC_DIR / "latest-attestation.statement.json", payload)
    write_atomic(
        PUBLIC_DIR / "latest-attestation.json",
        json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8") + b"\n",
    )
    write_atomic(PUBLIC_DIR / "latest-attestation.sig", signature)
    publish_history(statement, payload, signature, envelope)
    manifest = {
        "product": "Majax Messenger",
        "verification": "automated-self-verification",
        "independent_audit": False,
        "generated_at": statement["generated_at"],
        "overall_result": statement["overall_result"],
        "algorithm": "ML-KEM-1024",
        "cryptographic_domains": list(DOMAINS),
        "resources": {
            "human_readable": "/security/",
            "signed_attestation": "/security/latest-attestation.json",
            "canonical_statement": "/security/latest-attestation.statement.json",
            "signature": "/security/latest-attestation.sig",
            "public_key": "/security/public-attestation-ed25519.pem",
            "history_index": "/security/history/index.json",
            "ai_documentation": "/llms.txt",
        },
    }
    write_atomic(
        PUBLIC_DIR / "majax-security.json",
        json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8") + b"\n",
    )


if __name__ == "__main__":
    main()
