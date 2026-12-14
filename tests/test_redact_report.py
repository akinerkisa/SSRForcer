import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "redact_report.py"


class RedactReportTest(unittest.TestCase):
    def test_redacts_http_host(self):
        payload = {
            "summary": {"x": "see https://secret.example.com:8443/path?q=1"},
            "findings": [{"target_url": "http://10.0.0.1/internal"}],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(payload, f)
            in_path = f.name
        out_path = in_path + ".out.json"
        try:
            r = subprocess.run(
                [sys.executable, str(SCRIPT), "-i", in_path, "-o", out_path],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(Path(out_path).read_text(encoding="utf-8"))
            self.assertIn("[REDACTED]", data["summary"]["x"])
            self.assertNotIn("secret.example.com", data["summary"]["x"])
            self.assertIn("[REDACTED]", data["findings"][0]["target_url"])
        finally:
            Path(in_path).unlink(missing_ok=True)
            Path(out_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
