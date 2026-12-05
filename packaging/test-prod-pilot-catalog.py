import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("catalog", Path(__file__).with_name("prod-pilot-catalog.py"))
if spec is None or spec.loader is None:
    raise ImportError("Cannot load prod-pilot-catalog.py")
catalog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(catalog)

SOURCE = "a" * 40
WORKFLOW = "b" * 40
VERSION = "0.3.2"
RING = (
    "prod-monitoring-20261204:JvxQxhmOsYmH1agJfxuOcdJWSu-a4F0d4sYzN8Y3ziQ,"
    "prod-preflight-20261204:EPJMKe957nawgtEoROkgHH1F3IwRtGNnKQdcUYfk2IE"
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(root, version=VERSION):
    for target, (platform, arch, extension) in catalog.TARGETS.items():
        directory = root / f"safeagent-UNSIGNED-PROD-PILOT-{SOURCE}-{target}"
        directory.mkdir()
        name = f"safeagent-{version}-{platform}-{arch}.{extension}"
        installer = b"installer-" + target.encode()
        record = {
            "schemaVersion": 1, "channel": "prod-pilot", "agentVersion": version, "sourceCommit": SOURCE,
            "target": target, "extensionIds": [catalog.PROD_ID],
            "publicKeyIds": ["prod-monitoring-20261204", "prod-preflight-20261204"],
            "publicKeyRingSha256": sha(RING.encode()), "wireProtocolVersion": 2, "preflightGrantVersion": 3,
            "supportsPreflight": True, "developmentOnly": False, "signatureStatus": "unsigned", "notarized": False,
            "installer": name, "installerSha256": sha(installer), "installerSize": len(installer),
            "binarySha256": sha(b"binary-" + target.encode()), "parentCheck": "enforced", "os": platform,
            "arch": arch, "selfSigner": None, "workflowCommit": WORKFLOW, "runId": "123", "runAttempt": "1",
        }
        provenance = (json.dumps(record, indent=2) + "\n").encode()
        (directory / name).write_bytes(installer)
        (directory / "provenance.json").write_bytes(provenance)
        (directory / "SHA256SUMS").write_text(f"{sha(installer)}  {name}\n{sha(provenance)}  provenance.json\n")


class ProdCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        build(self.root)

    def validate(self, **overrides):
        values = dict(root=self.root, source=SOURCE, key_ring=RING)
        return catalog.validate(**(values | overrides))

    def folder(self, target="x86_64-unknown-linux-gnu"):
        return self.root / f"safeagent-UNSIGNED-PROD-PILOT-{SOURCE}-{target}"

    def test_complete_catalog_has_five_targets_and_the_prod_identity(self):
        uploads = self.validate()
        self.assertEqual(len(uploads), 16)
        name, data = uploads[-1]
        self.assertEqual(name, f"prod-pilot/{VERSION}/{SOURCE}/catalog.json")
        record = json.loads(data)
        self.assertEqual(record["channel"], "prod-pilot")
        self.assertEqual(record["extensionId"], catalog.PROD_ID)
        self.assertFalse(record["developmentOnly"])
        self.assertEqual(record["signatureStatus"], "unsigned")
        self.assertEqual({(p["platform"], p["arch"]) for p in record["packages"]},
                         {("windows", "x64"), ("macos", "arm64"), ("macos", "x64"), ("linux", "x64"), ("linux", "arm64")})
        self.assertNotIn(b"https://", data)
        self.assertNotIn(RING.encode(), data)
        self.assertNotIn(catalog.DEV_ID.encode(), data)

    def test_matches_the_assessment_api_prod_pilot_schema(self):
        apps = os.environ.get("NUCLEUS_APPS_DIR")
        if not apps:
            self.skipTest("set NUCLEUS_APPS_DIR to run the server's own validator")
        policy = Path(apps) / "apps/assessment/src/modules/v2/safeagent/distribution.policy.js"
        script = "const p=require(process.argv[1]);let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{try{p.catalog(JSON.parse(s));console.log('VALID')}catch(e){console.log('INVALID '+e.message)}})"
        env = os.environ | {"ASSESSMENT_V2_SAFEAGENT_CHANNEL": "prod-pilot", "ASSESSMENT_V2_SAFEAGENT_VERSION": VERSION,
                            "ASSESSMENT_V2_SAFEAGENT_SOURCE_COMMIT": SOURCE, "ASSESSMENT_V2_SAFEAGENT_BUCKET": "safeagent-prod-test"}
        result = subprocess.run(["node", "-e", script, str(policy)], input=self.validate()[-1][1].decode(),
                                capture_output=True, text=True, env=env, cwd=policy.parents[4], check=False)
        self.assertEqual(result.stdout.strip(), "VALID", result.stdout + result.stderr)

    def test_rejects_dev_or_malformed_key_rings(self):
        for ring in ("dev-monitoring-20261016:" + "A" * 43 + ",prod-preflight-20261204:" + "B" * 43,
                     "prod-monitoring-20261204:" + "A" * 43, RING + ",prod-extra-20261204:" + "C" * 43,
                     "prod-monitoring-20261204:" + "A" * 43 + ",prod-monitoring-20261204:" + "B" * 43):
            with self.subTest(ring=ring[:40]), self.assertRaises(ValueError):
                self.validate(key_ring=ring)

    def test_rejects_wrong_versions(self):
        for version in ("0.3.0", "0.2.8", "0.4.1", "0.3.1-rc1"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as other:
                build(Path(other), version)
                with self.assertRaises(ValueError):
                    catalog.validate(Path(other), SOURCE, RING)

    def test_rejects_dev_identity_and_tampering(self):
        provenance = self.folder() / "provenance.json"
        record = json.loads(provenance.read_text())
        record["extensionIds"] = [catalog.DEV_ID]
        provenance.write_text(json.dumps(record, indent=2) + "\n")
        with self.assertRaises(ValueError):
            self.validate()

    def test_rejects_modified_installer_missing_target_extra_artifact_and_mixed_runs(self):
        installer = next(self.folder().glob("*.deb"))
        original = installer.read_bytes()
        installer.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            self.validate()
        installer.write_bytes(original)
        (self.root / "unexpected").mkdir()
        with self.assertRaises(ValueError):
            self.validate()
        (self.root / "unexpected").rmdir()
        shutil.rmtree(self.folder("aarch64-apple-darwin"))
        with self.assertRaises(ValueError):
            self.validate()
        self.assertEqual(len(self.validate(allow_partial=("aarch64-apple-darwin",))), 13)

    def test_rejects_symlinks_and_bad_commit_ids(self):
        with self.assertRaises(ValueError):
            self.validate(source="A" * 40)
        installer = next(self.folder().glob("*.deb"))
        real = self.root / "real"
        installer.rename(real)
        installer.symlink_to(real)
        with self.assertRaises(ValueError):
            self.validate()

    def test_publish_is_create_only_and_never_targets_the_dev_bucket(self):
        class Blob:
            def __init__(self, store, name):
                self.store, self.name = store, name

            def upload_from_string(self, data, content_type, if_generation_match, retry):
                assert if_generation_match == 0 and retry is None
                self.store.append(self.name)

        class Bucket:
            def __init__(self):
                self.names = []

            def blob(self, name):
                return Blob(self.names, name)

        bucket = Bucket()
        uploads = self.validate()
        catalog.publish(bucket, uploads)
        self.assertEqual(bucket.names[-1], f"prod-pilot/{VERSION}/{SOURCE}/catalog.json")
        self.assertEqual(len(bucket.names), 16)
        out = subprocess.run(["python3", "-B", str(Path(catalog.__file__)), "--artifacts", str(self.root), "--source", SOURCE,
                              "--ring", str(self.root / "ring.txt"), "--catalog", str(self.root / "c.json"), "--publish",
                              "--bucket", "safeagent_org"], capture_output=True, text=True)
        self.assertNotEqual(out.returncode, 0)


if __name__ == "__main__":
    unittest.main()
