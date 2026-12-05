"""Validate downloaded Prod pilot artifacts and build the catalog the Assessment API serves.

Run locally by a person after downloading the approved workflow run's artifacts; the workflow itself
never publishes. Validation needs no cloud access. --publish is create-only (an existing object stops
the run) and needs --bucket plus Application Default Credentials that Ayush approved for the Prod bucket.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

PROD_ID = "hmlbkgmomdnmpekmppmklmnbphhjncmk"
DEV_ID = "lfmldljfbheedcddndbnfckfkhjmkekp"
VERSION_PATTERN = re.compile(r"0\.3\.[1-9][0-9]{0,3}")
KEY_ID = re.compile(r"prod-[a-z]+-[0-9]{8}")
TARGETS = {
    "x86_64-pc-windows-msvc": ("windows", "x64", "exe"),
    "aarch64-apple-darwin": ("macos", "arm64", "pkg"),
    "x86_64-apple-darwin": ("macos", "x64", "pkg"),
    "x86_64-unknown-linux-gnu": ("linux", "x64", "deb"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64", "deb"),
}
# Exact contract of the Assessment API (distribution.policy.js) for channel prod-pilot.
CATALOG_KEYS = frozenset({
    "schemaVersion", "channel", "agentVersion", "sourceCommit", "workflowCommit", "runId",
    "runAttempt", "wireProtocolVersion", "preflightGrantVersion", "supportsPreflight",
    "developmentOnly", "signatureStatus", "notarized", "extensionId", "publicKeyIds",
    "publicKeyRingSha256", "packages",
})
PACKAGE_KEYS = frozenset({
    "target", "platform", "arch", "filename", "objectPath", "sha256", "size",
    "provenanceObjectPath", "provenanceSha256", "checksumsObjectPath", "checksumsSha256",
})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def strict_json(data):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON field")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique_pairs)


def folder(root, source, target):
    return root / f"safeagent-UNSIGNED-PROD-PILOT-{source}-{target}"


def validate(root, source, key_ring, allow_partial=()):
    """Return [(object name, bytes)] with the catalog last. allow_partial lists targets deliberately omitted."""
    require(re.fullmatch(r"[0-9a-f]{40}", source), "Expected full lowercase commit SHA")
    ids = [entry.split(":", 1)[0] for entry in key_ring.split(",")]
    require(all(re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z0-9_-]{43}", e) for e in key_ring.split(",")),
            "Approved public key ring required")
    require(all(KEY_ID.fullmatch(i) for i in ids) and len(set(ids)) == len(ids), "Ring must hold distinct prod-* keys only")
    key_ids = sorted(ids)
    require(len(key_ids) == 2, "The server contract expects exactly the monitoring and preflight key")
    targets = {t: v for t, v in TARGETS.items() if t not in allow_partial}
    root = Path(root)
    require(root_ok(root), "Invalid artifact root")
    require({p.name for p in root.iterdir()} == {folder(root, source, t).name for t in targets}, "Require exactly the expected artifacts")
    records = {t: strict_json((folder(root, source, t) / "provenance.json").read_bytes()) for t in targets}
    versions = {r.get("agentVersion") for r in records.values()}
    require(len(versions) == 1, "All targets must share one agent version")
    version = versions.pop()
    require(isinstance(version, str) and VERSION_PATTERN.fullmatch(version), "Prod pilot requires 0.3.1 or later (0.3.x)")
    runs = {(r.get("workflowCommit"), r.get("runId"), r.get("runAttempt")) for r in records.values()}
    require(len(runs) == 1, "All targets must come from one workflow run")
    workflow, run_id, attempt = runs.pop()
    require(isinstance(workflow, str) and re.fullmatch(r"[0-9a-f]{40}", workflow), "Invalid workflow commit")
    require(isinstance(run_id, str) and re.fullmatch(r"[1-9][0-9]*", run_id), "Invalid run id")
    require(isinstance(attempt, str) and re.fullmatch(r"[1-9][0-9]*", attempt), "Invalid run attempt")
    prefix = f"prod-pilot/{version}/{source}"
    packages, uploads = [], []
    for target, (platform, arch, extension) in targets.items():
        directory = folder(root, source, target)
        require(directory.is_dir() and not directory.is_symlink(), "Invalid artifact directory")
        filename = f"safeagent-{version}-{platform}-{arch}.{extension}"
        names = {filename, "provenance.json", "SHA256SUMS"}
        require({p.name for p in directory.iterdir()} == names, "Unexpected or missing artifact files")
        files = {}
        for name in names:
            path = directory / name
            require(path.is_file() and not path.is_symlink(), "Artifact must be a regular file")
            files[name] = path.read_bytes()
        installer_hash, provenance_hash = digest(files[filename]), digest(files["provenance.json"])
        require(files["SHA256SUMS"] == f"{installer_hash}  {filename}\n{provenance_hash}  provenance.json\n".encode(),
                "Checksum mismatch or unexpected checksum entries")
        require(len(files[filename]) > 0, "Empty installer")
        record = records[target]
        binary_hash = record.get("binarySha256")
        require(isinstance(binary_hash, str) and re.fullmatch(r"[0-9a-f]{64}", binary_hash), f"Missing inner binary hash for {target}")
        expected = {
            "schemaVersion": 1, "channel": "prod-pilot", "agentVersion": version, "sourceCommit": source,
            "target": target, "extensionIds": [PROD_ID], "publicKeyIds": key_ids,
            "publicKeyRingSha256": digest(key_ring.encode()), "wireProtocolVersion": 2, "preflightGrantVersion": 3,
            "supportsPreflight": True, "developmentOnly": False, "signatureStatus": "unsigned", "notarized": False,
            "installer": filename, "installerSha256": installer_hash, "installerSize": len(files[filename]),
            "binarySha256": binary_hash, "parentCheck": "enforced", "os": platform, "arch": arch, "selfSigner": None,
            "workflowCommit": workflow, "runId": run_id, "runAttempt": attempt,
        }
        require(record == expected and all(type(record[k]) is type(v) for k, v in expected.items()), f"Provenance mismatch for {target}")
        require(DEV_ID not in files["provenance.json"].decode(), "Dev identity must never appear")
        target_prefix = f"{prefix}/{target}"
        packages.append({
            "target": target, "platform": platform, "arch": arch, "filename": filename,
            "objectPath": f"{target_prefix}/{filename}", "sha256": installer_hash, "size": len(files[filename]),
            "provenanceObjectPath": f"{target_prefix}/provenance.json", "provenanceSha256": provenance_hash,
            "checksumsObjectPath": f"{target_prefix}/SHA256SUMS", "checksumsSha256": digest(files["SHA256SUMS"]),
        })
        uploads.extend((f"{target_prefix}/{n}", files[n]) for n in (filename, "provenance.json", "SHA256SUMS"))
    catalog = {
        "schemaVersion": 1, "channel": "prod-pilot", "agentVersion": version, "sourceCommit": source,
        "workflowCommit": workflow, "runId": run_id, "runAttempt": attempt, "wireProtocolVersion": 2,
        "preflightGrantVersion": 3, "supportsPreflight": True, "developmentOnly": False, "signatureStatus": "unsigned",
        "notarized": False, "extensionId": PROD_ID, "publicKeyIds": key_ids,
        "publicKeyRingSha256": digest(key_ring.encode()), "packages": packages,
    }
    require(set(catalog) == CATALOG_KEYS and all(set(p) == PACKAGE_KEYS for p in packages), "Catalog keys differ from the Assessment API contract")
    uploads.append((f"{prefix}/catalog.json", (json.dumps(catalog, indent=2) + "\n").encode()))
    return uploads


def root_ok(root):
    return root.is_dir() and not root.is_symlink()


def publish(bucket, uploads):
    for name, data in uploads:
        content_type = "application/json" if name.endswith(".json") else (
            "text/plain" if name.endswith("SHA256SUMS") else "application/octet-stream")
        blob = bucket.blob(name)
        blob.cache_control = "private, no-store"
        blob.upload_from_string(data, content_type=content_type, if_generation_match=0, retry=None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--source", required=True, help="40-character source SHA the workflow built")
    parser.add_argument("--ring", type=Path, required=True, help="file holding the PUBLIC key ring")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--bucket")
    args = parser.parse_args()
    uploads = validate(args.artifacts, args.source, args.ring.read_text().strip())
    args.catalog.write_bytes(uploads[-1][1])
    print(f"Valid: {len(uploads) - 1} objects plus catalog for {uploads[-1][0]}")
    if args.publish:
        require(args.bucket and re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,61}[a-z0-9]", args.bucket), "Valid --bucket required")
        require(args.bucket != "safeagent_org", "The Dev bucket must never receive Prod pilot packages")
        from google.cloud import storage
        publish(storage.Client(project="quad-356706").bucket(args.bucket), uploads)


if __name__ == "__main__":
    main()
