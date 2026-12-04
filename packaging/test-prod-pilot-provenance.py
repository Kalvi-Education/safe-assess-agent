import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "prod_provenance", Path(__file__).with_name("prod-pilot-provenance.py")
)
if spec is None or spec.loader is None:
    raise ImportError("Cannot load prod-pilot-provenance.py")
provenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provenance)

RING = (
    "prod-monitoring-20261204:JvxQxhmOsYmH1agJfxuOcdJWSu-a4F0d4sYzN8Y3ziQ,"
    "prod-preflight-20261204:EPJMKe957nawgtEoROkgHH1F3IwRtGNnKQdcUYfk2IE"
)
KEY = "JvxQxhmOsYmH1agJfxuOcdJWSu-a4F0d4sYzN8Y3ziQ"
SHA = "a" * 40
MAC = "aarch64-apple-darwin"


def metadata(version):
    return json.dumps({"packages": [{"name": "safeagent", "version": version}]})


def environment(**overrides):
    env = {
        "SOURCE_SHA": SHA,
        "TARGET": MAC,
        "SAFEAGENT_ALLOWED_EXTENSION_IDS": provenance.PROD_ID,
        "SAFEAGENT_AUTH_PUBLIC_KEYS": RING,
        "GITHUB_SHA": "b" * 40,
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
    }
    env.update(overrides)
    return env


def read_record():
    try:
        return json.loads(Path("dist/provenance.json").read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise AssertionError("provenance.json was not written as valid JSON") from error


class Workspace:
    """A throwaway checkout layout with one installer and one binary."""

    def __init__(self, target=MAC, version="0.3.1", build_info="parentCheck=enforced\n", installer=True):
        self.target = target
        self.version = version
        self.build_info = build_info
        self.installer = installer

    def __enter__(self):
        self.directory = tempfile.TemporaryDirectory()
        self.old = os.getcwd()
        os.chdir(self.directory.name)
        Path("dist").mkdir()
        if self.installer:
            name = f"safeagent-{self.version}-{provenance.TARGETS[self.target]}"
            Path("dist", name).write_bytes(b"installer-placeholder")
        exe = "safeagent.exe" if self.target.endswith("windows-msvc") else "safeagent"
        binary = Path("target", self.target, "release", exe)
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"binary-placeholder")
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        os.chdir(self.old)
        self.directory.cleanup()
        return False

    def run(self, env, git_outputs=None):
        outputs = git_outputs if git_outputs is not None else [SHA, "", metadata(self.version)]
        with patch.dict(os.environ, env, clear=True), patch.object(
            provenance, "command", side_effect=outputs
        ), patch.object(provenance.subprocess, "run") as run, patch.object(
            provenance.subprocess, "check_output", return_value=self.build_info
        ):
            provenance.main()
            return run


class ProdPilotProvenanceTests(unittest.TestCase):
    def test_every_target_records_the_prod_identity_and_stays_unsigned(self):
        for target in provenance.TARGETS:
            with self.subTest(target=target), Workspace(target) as work:
                run = work.run(environment(TARGET=target))
                # The production validator runs, never the --internal-dev one.
                validator = run.call_args_list[1].args[0]
                self.assertIn("validate-auth-config", validator)
                self.assertNotIn("--internal-dev", validator)
                record = read_record()
                text = Path("dist/provenance.json").read_text()
                self.assertEqual(record["channel"], "prod-pilot")
                self.assertEqual(record["extensionIds"], [provenance.PROD_ID])
                self.assertNotIn(provenance.DEV_ID, text)
                self.assertEqual(record["signatureStatus"], "unsigned")
                self.assertFalse(record["notarized"])
                self.assertFalse(record["developmentOnly"])
                self.assertEqual(record["agentVersion"], "0.3.1")
                self.assertEqual(
                    record["publicKeyIds"],
                    ["prod-monitoring-20261204", "prod-preflight-20261204"],
                )
                self.assertEqual(
                    record["publicKeyRingSha256"], hashlib.sha256(RING.encode()).hexdigest()
                )
                self.assertEqual(record["parentCheck"], "enforced")
                self.assertEqual(
                    record["binarySha256"], hashlib.sha256(b"binary-placeholder").hexdigest()
                )
                # Key material itself never lands in the manifest.
                self.assertNotIn(KEY[:16], text)
                for line in Path("dist/SHA256SUMS").read_text().splitlines():
                    digest, name = line.split("  ")
                    self.assertEqual(digest, hashlib.sha256(Path("dist", name).read_bytes()).hexdigest())
                self.assertNotIn(b"\r", Path("dist/SHA256SUMS").read_bytes())

    def test_dev_identity_is_refused_alone_or_mixed_in(self):
        for ids in (
            provenance.DEV_ID,
            f"{provenance.PROD_ID},{provenance.DEV_ID}",
            "",
            "a" * 32,
        ):
            with self.subTest(ids=ids), Workspace() as work, self.assertRaises(ValueError):
                work.run(environment(SAFEAGENT_ALLOWED_EXTENSION_IDS=ids))

    def test_dev_duplicate_or_malformed_key_rings_are_refused(self):
        for ring in (
            "",
            f"dev-preflight-20261016:{KEY}",
            f"prod-preflight-20261204:{KEY},dev-monitoring-20261016:{KEY}",
            f"prod-preflight-20261204:{KEY},prod-preflight-20261204:{KEY}",
            f"preflight-20261204:{KEY}",
            f"prod-preflight-2026:{KEY}",
        ):
            with self.subTest(ring=ring), Workspace() as work, self.assertRaises(ValueError):
                work.run(environment(SAFEAGENT_AUTH_PUBLIC_KEYS=ring))

    def test_only_0_3_1_or_later_in_the_0_3_line_is_accepted(self):
        for version in ("0.3.1", "0.3.2", "0.3.12"):
            with self.subTest(version=version), Workspace(version=version) as work:
                work.run(environment())
        # 0.3.0 was built against the Dev identity and shares installer names with Dev.
        for version in ("0.3.0", "0.2.8", "0.4.0", "1.3.1", "0.3", "0.3.1-rc1", "0.3.x"):
            with self.subTest(version=version), Workspace(version=version) as work, self.assertRaises(ValueError):
                work.run(environment())

    def test_binary_with_the_parent_check_disabled_is_refused(self):
        with Workspace(build_info="parentCheck=disabled\n") as work, self.assertRaises(ValueError):
            work.run(environment())

    def test_ref_mismatch_dirty_tree_and_missing_installer_fail(self):
        cases = [
            ("main", []),
            (SHA, ["b" * 40]),
            (SHA, [SHA, " M Cargo.toml"]),
        ]
        for sha, outputs in cases:
            with self.subTest(sha=sha, outputs=outputs), Workspace() as work, self.assertRaises(ValueError):
                work.run(environment(SOURCE_SHA=sha), git_outputs=outputs)
        with Workspace(installer=False) as work, self.assertRaises(ValueError):
            work.run(environment())

    def test_unreadable_cargo_metadata_aborts_instead_of_defaulting(self):
        with Workspace() as work, self.assertRaises(ValueError):
            work.run(environment(), git_outputs=[SHA, "", "not json"])


class WorkflowGuardTests(unittest.TestCase):
    """The workflow file is the control; assert it cannot sign, publish or accept Dev input."""

    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/safeagent-prod-pilot.yml"
        cls.text = path.read_text()
        cls.body = "\n".join(
            line for line in cls.text.splitlines() if not line.lstrip().startswith("#")
        )

    def test_it_never_signs_or_publishes(self):
        for forbidden in (
            "--release",
            "-Release",
            "secrets.",
            "gh release",
            "id-token",
            "gcloud",
            "gsutil",
            "contents: write",
            "publish",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.body)

    def test_it_is_bound_to_the_prod_identity_and_its_own_environment(self):
        self.assertIn("hmlbkgmomdnmpekmppmklmnbphhjncmk", self.text)
        self.assertNotIn(provenance.DEV_ID, self.text)
        self.assertIn("environment: safeagent-prod-pilot", self.text)
        self.assertIn("refs/heads/main", self.text)
        self.assertIn("validate-auth-config", self.text)
        self.assertNotIn("--internal-dev", self.text)
        self.assertIn("prod-pilot-provenance.py", self.text)


if __name__ == "__main__":
    unittest.main()
