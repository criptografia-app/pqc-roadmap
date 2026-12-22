"""Stdlib unittest suite: python -m unittest discover -s tests -v"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pqc_roadmap import analyse, render_markdown  # noqa: E402

SAMPLE = json.loads(
    (ROOT / "examples" / "sample-inventory.json").read_text(encoding="utf-8")
)


def inventory(**system_overrides):
    system = {
        "name": "svc",
        "owner": "team",
        "data_sensitivity": "high",
        "exposure": "internet",
        "data_retention_years": 10,
        "algorithms": [{"name": "RSA", "purpose": "signatures",
                        "key_size": 2048}],
    }
    system.update(system_overrides)
    return {"organization": "Test Org", "systems": [system]}


class TestAnalyse(unittest.TestCase):
    def test_sample_counts_and_sorting(self):
        findings = analyse(SAMPLE)
        self.assertEqual(len(findings), 8)
        scores = [f.score for f in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(findings[0].priority, "P0")

    def test_harvest_now_flag(self):
        findings = analyse(SAMPLE)
        flagged = {(f.system, f.algorithm)
                   for f in findings if f.harvest_now_risk}
        # Internet-exposed, critical, 15-year retention: yes.
        self.assertIn(("customer-api", "ECDHE"), flagged)
        # Internal-only archive: no harvest-now flag despite 25 years.
        self.assertNotIn(("document-archive", "RSA"), flagged)

    def test_status_classification(self):
        by_algo = {f.algorithm: f.status for f in analyse(SAMPLE)}
        self.assertEqual(by_algo["RSA"], "quantum-vulnerable")
        self.assertEqual(by_algo["SHA-1"], "broken")
        self.assertEqual(by_algo["AES-128"], "upgrade")
        self.assertEqual(by_algo["ML-DSA"], "pqc-ready")
        self.assertEqual(by_algo["AES-256"], "acceptable")

    def test_unknown_algorithm_not_assumed_safe(self):
        findings = analyse(inventory(algorithms=["FROBNICATE-9000"]))
        self.assertEqual(findings[0].status, "unknown")
        self.assertIn("manually", findings[0].recommendation)

    def test_algorithm_suffix_normalised(self):
        findings = analyse(inventory(algorithms=["RSA-4096"]))
        self.assertEqual(findings[0].status, "quantum-vulnerable")

    def test_common_real_world_names(self):
        cases = {
            "ML-KEM-768": "pqc-ready", "ML_DSA_65": "pqc-ready",
            "SLH-DSA-SHA2-128s": "pqc-ready", "X25519MLKEM768": "pqc-ready",
            "SecP256r1MLKEM768": "pqc-ready", "AES-256-GCM": "acceptable",
            "aes_128_gcm": "upgrade", "AES256": "acceptable", "SHA256": "acceptable",
            "ChaCha20-Poly1305": "acceptable", "HMAC-SHA256": "acceptable",
            "EdDSA": "quantum-vulnerable", "secp256k1": "quantum-vulnerable",
            "P-256": "quantum-vulnerable", "ffdhe2048": "quantum-vulnerable",
            "DSA-2048": "quantum-vulnerable", "TripleDES": "broken", "sha1": "broken",
        }
        for name, status in cases.items():
            findings = analyse(inventory(algorithms=[name]))
            self.assertEqual(findings[0].status, status, name)

    def test_signature_only_use_is_not_harvest_now(self):
        exposed = dict(exposure="internet", data_retention_years=20)
        sign = analyse(inventory(algorithms=[{"name": "ECDSA-P256", "purpose": "TLS key exchange"}], **exposed))
        self.assertFalse(sign[0].harvest_now_risk)  # ECDSA only signs
        cert = analyse(inventory(algorithms=[{"name": "RSA-2048", "purpose": "certificate signatures"}], **exposed))
        self.assertFalse(cert[0].harvest_now_risk)
        kex = analyse(inventory(algorithms=[{"name": "RSA-2048", "purpose": "key transport"}], **exposed))
        self.assertTrue(kex[0].harvest_now_risk)
        x = analyse(inventory(algorithms=["X25519"], **exposed))
        self.assertTrue(x[0].harvest_now_risk)

    def test_invalid_inventories_raise(self):
        for bad in (
            None,
            {},
            {"systems": []},
            inventory(data_sensitivity="spicy"),
            inventory(exposure="the-moon"),
            inventory(data_retention_years=-1),
            inventory(algorithms=[]),
            inventory(name=""),
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                analyse(bad)

    def test_template_is_valid_inventory(self):
        template = json.loads(
            (ROOT / "templates" / "inventory-template.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(analyse(template)), 2)


class TestRender(unittest.TestCase):
    def test_markdown_sections_and_cta(self):
        markdown = render_markdown(SAMPLE, analyse(SAMPLE))
        for needle in (
            "# PQC Migration Roadmap",
            "## CBOM-style inventory",
            "## Phased roadmap",
            "2030",
            "2035",
            "harvest-now",
            "US$400",
            "marco@criptografia.app",
            "criptografia.app",
        ):
            self.assertIn(needle, markdown)

    def test_pipe_in_name_escaped(self):
        inv = inventory(name="a|b")
        markdown = render_markdown(inv, analyse(inv))
        self.assertIn("a\\|b", markdown)


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "pqc_roadmap", *args],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )

    def test_cli_markdown(self):
        result = self.run_cli("examples/sample-inventory.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CBOM-style inventory", result.stdout)

    def test_cli_json(self):
        result = self.run_cli(
            "examples/sample-inventory.json", "--format", "json"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(len(payload), 8)
        self.assertEqual(payload[0]["priority"], "P0")

    def test_cli_missing_file_fails(self):
        result = self.run_cli("nope.json")
        self.assertEqual(result.returncode, 1)
        self.assertIn("error:", result.stderr)


if __name__ == "__main__":
    unittest.main()
