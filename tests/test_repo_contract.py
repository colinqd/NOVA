from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RepositoryContractTests(unittest.TestCase):
    def test_required_governance_files_exist(self):
        for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE-DECISION.md"):
            with self.subTest(name=name):
                self.assertTrue((ROOT / name).is_file())

    def test_architecture_gates_exist(self):
        for name in (
            "docs/ARCHITECTURE.md",
            "docs/PROTOCOL-v0.1.md",
            "docs/THREAT-MODEL.md",
            "docs/INIT-002-REVIEW-CHECKLIST.md",
            "docs/INIT-003-MASQUE-SPIKE.md",
            "docs/IMPLEMENTATION-STATUS.md",
        ):
            with self.subTest(name=name):
                self.assertTrue((ROOT / name).is_file())

    def test_protocol_is_explicitly_draft(self):
        protocol = (ROOT / "docs/PROTOCOL-v0.1.md").read_text(encoding="utf-8")
        self.assertIn("not frozen", protocol.lower())
        self.assertIn("cryptography", protocol.lower())

    def test_ci_uses_read_only_permissions_and_pinned_actions(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("contents: read", ci)
        self.assertIn("actions/checkout@", ci)
        self.assertNotIn("actions/checkout@v", ci)

    def test_data_model_avoids_destination_history(self):
        data_model = (ROOT / "docs/DATA-MODEL.md").read_text(encoding="utf-8")
        self.assertIn("no browsing destinations", data_model.lower())


if __name__ == "__main__":
    unittest.main()
