"""Provenance for the UNSIGNED production-pilot build; never an approval or a signed attestation.

The Prod pilot reuses the Dev packaging scripts in unsigned mode but is bound to the Prod extension
identity and a Prod-only key ring. This script refuses anything that looks like the Dev channel.
"""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

PROD_ID = "hmlbkgmomdnmpekmppmklmnbphhjncmk"
DEV_ID = "lfmldljfbheedcddndbnfckfkhjmkekp"
TARGETS = {
    "x86_64-pc-windows-msvc": "windows-x64.exe",
    "aarch64-apple-darwin": "macos-arm64.pkg",
    "x86_64-apple-darwin": "macos-x64.pkg",
    "x86_64-unknown-linux-gnu": "linux-x64.deb",
    "aarch64-unknown-linux-gnu": "linux-arm64.deb",
}
# HIBu's Prod build approves exactly the 0.3.x line. 0.3.0 was the Dev-ID build and shares its
# installer filenames, so a Prod pilot must be 0.3.1 or later.
VERSION_PATTERN = re.compile(r"0\.3\.[1-9][0-9]*")
KEY_ID = re.compile(r"prod-[a-z]+-[0-9]{8}")


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def key_ids(ring):
    entries = ring.split(",")
    ids = [entry.split(":", 1)[0] for entry in entries]
    require(all(KEY_ID.fullmatch(value) for value in ids), "Production ring must contain only prod-* keys")
    require(len(set(ids)) == len(ids), "Duplicate key ID")
    return sorted(ids)


def main():
    sha = os.environ["SOURCE_SHA"]
    target = os.environ["TARGET"]
    require(re.fullmatch(r"[0-9a-f]{40}", sha) is not None, "Source must be a full immutable SHA")
    require(command("git", "rev-parse", "HEAD") == sha, "Checked-out source must match the SHA")
    require(not command("git", "status", "--porcelain", "--untracked-files=all"), "Source tree must remain clean")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main"], check=True)
    ids = os.environ.get("SAFEAGENT_ALLOWED_EXTENSION_IDS", "")
    require(ids == PROD_ID, "The Prod pilot is bound to exactly the Prod extension identity")
    require(DEV_ID not in ids, "The Dev identity must never appear in a Prod pilot build")
    ring = os.environ.get("SAFEAGENT_AUTH_PUBLIC_KEYS", "")
    public_key_ids = key_ids(ring)
    # The same validator the signed release uses, in production mode (rejects Dev keys and the Dev ID).
    subprocess.run(["cargo", "run", "--locked", "--example", "validate-auth-config"], check=True)
    try:
        metadata = json.loads(command("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))
    except (subprocess.CalledProcessError, json.JSONDecodeError) as error:
        raise ValueError("Cannot read the agent version from Cargo metadata") from error
    version = next(p["version"] for p in metadata["packages"] if p["name"] == "safeagent")
    require(VERSION_PATTERN.fullmatch(version) is not None, "The Prod pilot requires agent version 0.3.1 or later (0.3.x)")
    dist = Path("dist")
    installer = dist / f"safeagent-{version}-{TARGETS[target]}"
    require(installer.is_file(), "Expected unsigned installer missing")
    installers = list(dist.glob("*.exe")) + list(dist.glob("*.pkg")) + list(dist.glob("*.deb"))
    require(installers == [installer], "Unexpected installers in distribution directory")
    digest = hashlib.sha256(installer.read_bytes()).hexdigest()
    binary = Path("target") / target / "release" / ("safeagent.exe" if target.endswith("windows-msvc") else "safeagent")
    require(binary.is_file(), "Expected release binary missing")
    build_info = subprocess.check_output([str(binary), "--build-info"], text=True).split()
    require("parentCheck=enforced" in build_info, "Distributed binary must enforce the Chrome parent check")
    provenance = {
        "schemaVersion": 1,
        "channel": "prod-pilot",
        "agentVersion": version,
        "sourceCommit": sha,
        "target": target,
        "extensionIds": [PROD_ID],
        "publicKeyIds": public_key_ids,
        "publicKeyRingSha256": hashlib.sha256(ring.encode()).hexdigest(),
        "wireProtocolVersion": 2,
        "preflightGrantVersion": 3,
        "supportsPreflight": True,
        "developmentOnly": False,
        "signatureStatus": "unsigned",
        "notarized": False,
        "installer": installer.name,
        "installerSha256": digest,
        "installerSize": installer.stat().st_size,
        "binarySha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "parentCheck": "enforced",
        "os": "windows" if target.endswith("windows-msvc") else "linux" if target.endswith("linux-gnu") else "macos",
        "arch": "x64" if target.startswith("x86_64") else "arm64",
        "selfSigner": None,
        "workflowCommit": os.environ["GITHUB_SHA"],
        "runId": os.environ["GITHUB_RUN_ID"],
        "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
    }
    manifest = dist / "provenance.json"
    manifest.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8", newline="\n")
    manifest_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    (dist / "SHA256SUMS").write_text(
        f"{digest}  {installer.name}\n{manifest_digest}  {manifest.name}\n", encoding="utf-8", newline="\n"
    )


if __name__ == "__main__":
    main()
