import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from verify_terraform_supply_chain import audit_directory  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestHCSEC202664SupplyChain(unittest.TestCase):
    def test_repository_passes_supply_chain_audit(self):
        findings = audit_directory(REPO_ROOT)
        blocking = [f for f in findings if f.severity in {"CRITICAL", "HIGH"}]
        self.assertEqual(
            blocking,
            [],
            f"Unexpected HCSEC-2026-64 supply-chain findings: {blocking}",
        )

    def test_detects_floating_provider_constraint_and_missing_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.tf").write_text(
                """
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.49.0"
    }
  }
}
""",
                encoding="utf-8",
            )
            findings = audit_directory(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("HCSEC-PROV-FLOATING", rule_ids)
            self.assertIn("HCSEC-LOCK-MISSING", rule_ids)

    def test_detects_unverified_hashicorp_download_and_mutable_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                """
jobs:
  deploy:
    steps:
      - uses: hashicorp/setup-terraform@v3
      - run: |
          curl -fsSL https://releases.hashicorp.com/terraform/1.17.1/terraform_1.17.1_linux_amd64.zip -o tf.zip
          terraform init -upgrade
""",
                encoding="utf-8",
            )
            findings = audit_directory(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("HCSEC-CI-UNVERIFIED-BINARY", rule_ids)
            self.assertIn("HCSEC-INIT-UPGRADE", rule_ids)
            self.assertIn("HCSEC-INIT-MUTABLE-LOCKFILE", rule_ids)
            self.assertIn("HCSEC-GHA-UNPINNED-HASHICORP", rule_ids)

    def test_detects_lockfile_missing_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.tf").write_text(
                """
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.49.0"
    }
  }
}
""",
                encoding="utf-8",
            )
            (root / ".terraform.lock.hcl").write_text(
                """
provider "registry.terraform.io/hashicorp/aws" {
  version     = "6.49.0"
  constraints = "6.49.0"
  hashes = [
    "h1:onlyh1present=",
  ]
}
""",
                encoding="utf-8",
            )
            findings = audit_directory(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("HCSEC-LOCK-MISSING-HASHES", rule_ids)

    def test_detects_non_normalized_lockfile_constraint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.tf").write_text(
                """
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.49.0"
    }
  }
}
""",
                encoding="utf-8",
            )
            (root / ".terraform.lock.hcl").write_text(
                """
provider "registry.terraform.io/hashicorp/aws" {
  version     = "6.49.0"
  constraints = "= 6.49.0"
  hashes = [
    "h1:abc=",
    "zh:def",
  ]
}
""",
                encoding="utf-8",
            )
            findings = audit_directory(root)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("HCSEC-LOCK-NONNORMALIZED-CONSTRAINT", rule_ids)


if __name__ == "__main__":
    unittest.main()
