import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


timeline = load_module("timeline_under_test", "tool/correlate/timeline.py")
scenario1 = load_module("scenario1_under_test", "tool/scenarios/scenario1_web_misconfig.py")


def nginx(second, path="/status", ip="127.0.0.1", status=200):
    return {"source": "nginx_access", "timestamp_utc": f"2026-05-15T11:00:{second:02d}Z",
            "src_ip": ip, "path": path, "status_code": status}


class DetectionTests(unittest.TestCase):
    def test_rapid_requests_requires_same_ip_uri_and_five_second_window(self):
        burst = [nginx(second) for second in (0, 1, 2, 3, 4)]
        self.assertEqual(len(timeline.detect_rapid_requests(burst)), 1)
        self.assertEqual(timeline.detect_rapid_requests([nginx(s) for s in (0, 10, 20, 30, 40)]), [])
        self.assertEqual(timeline.detect_rapid_requests([nginx(s, ip=str(s)) for s in range(5)]), [])
        self.assertEqual(timeline.detect_rapid_requests([nginx(s, path=f"/{s}") for s in range(5)]), [])

    def test_bulk_download_requires_three_distinct_documents_within_ten_seconds(self):
        paths = [f"/documents/download/{i}" for i in (1, 2, 3)]
        self.assertEqual(len(timeline.detect_bulk_download([nginx(i, path) for i, path in enumerate(paths)])), 1)
        self.assertEqual(timeline.detect_bulk_download([nginx(i, paths[0]) for i in range(3)]), [])
        self.assertEqual(timeline.detect_bulk_download([nginx(i * 11, path) for i, path in enumerate(paths)]), [])
        self.assertEqual(timeline.detect_bulk_download([nginx(i, path, ip=str(i)) for i, path in enumerate(paths)]), [])


class ScenarioTests(unittest.TestCase):
    def test_unauthenticated_403_does_not_count_as_attack_success(self):
        class Response:
            def __init__(self, status, text="", server="nginx"):
                self.status_code = status
                self.text = text
                self.headers = {"Server": server}

        responses = [Response(200), Response(403), Response(403, "Access Denied"),
                     Response(403), Response(200)]
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            with patch.object(scenario1, "OUTPUT_DIR", Path(folder)):
                with patch.object(scenario1.requests, "get", side_effect=responses):
                    with contextlib.redirect_stdout(io.StringIO()):
                        scenario1.run()
            evidence = json.loads((Path(folder) / "scenario1_evidence.json").read_text())
        self.assertEqual(evidence["steps_succeeded"], 1)
        self.assertEqual(evidence["attack_success_rate_pct"], 20.0)
        self.assertEqual([x["result"] for x in evidence["evidence"]],
                         ["SUCCESS", "BLOCKED", "BLOCKED", "BLOCKED", "NOT DISCLOSED"])


if __name__ == "__main__":
    unittest.main()
