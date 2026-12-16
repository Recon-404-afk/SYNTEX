import json
import sqlite3
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPMessage
from io import BytesIO
from pathlib import Path
from threading import Barrier
from unittest.mock import MagicMock, patch

from reportlab import rl_config

from syntex import active_dast, evaluation, evaluation_routes, lab, passive_dast, static_analysis
from syntex import web as app


class AppTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.database = Path(directory) / "test.db"
        self.results = Path(directory) / "evaluation_results.json"
        self.enterContext(patch.object(app, "DB", self.database))
        self.enterContext(patch.object(evaluation_routes, "RESULTS_FILE", self.results))
        self.client = app.app.test_client()

    def csrf_token(self, client=None):
        if client is None:
            client = self.client
        self.assertEqual(client.get("/").status_code, 200)
        with client.session_transaction() as session:
            return session["token"]

    def upload(self, source, name="fixture.py"):
        return self.client.post("/", data={
            "kind": "SAST",
            "token": self.csrf_token(),
            "source": (BytesIO(source), name),
        })

    def add_scan(self, findings, kind="SAST"):
        with app.db() as conn:
            return conn.execute(
                "INSERT INTO scans(kind, target, findings) VALUES (?, ?, ?)",
                (kind, "fixture.py", json.dumps(findings)),
            ).lastrowid

    def test_navigation_csrf_and_trusted_host(self):
        homepage = self.client.get("/")
        self.assertIn(b'href="/evaluation"', homepage.data)
        self.assertIn("frame-ancestors 'none'", homepage.headers["Content-Security-Policy"])
        self.assertIn("HttpOnly", homepage.headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", homepage.headers["Set-Cookie"])
        self.assertEqual(self.client.get("/", headers={"Host": "foreign.invalid"}).status_code, 400)
        self.assertEqual(self.client.get("/evaluation").status_code, 200)
        self.assertEqual(self.client.get("/evaluation/export").status_code, 404)
        self.assertEqual(self.client.get("/report/999").status_code, 404)
        self.assertEqual(self.client.post("/", data={"kind": "SAST"}).status_code, 400)
        self.assertEqual(self.client.post("/", data={"token": "\u2603"}).status_code, 400)
        self.assertEqual(self.client.post("/evaluation", data={"suite": "sast"}).status_code, 400)

    def test_scan_forms_and_navigation_have_accessible_landmarks(self):
        dashboard = self.client.get("/").get_data(as_text=True)
        self.assertRegex(dashboard, r'<a\b[^>]*href="#main-content"')
        self.assertRegex(dashboard, r'<main\b[^>]*id="main-content"[^>]*tabindex="-1"')
        self.assertRegex(dashboard, r'<a\b[^>]*href="/"[^>]*aria-current="page"')
        for field in ("python-source", "passive-target", "active-target"):
            with self.subTest(field=field):
                self.assertRegex(dashboard, rf'<label\b[^>]*for="{field}"')
                self.assertRegex(dashboard, rf'<input\b[^>]*id="{field}"')
        performance = self.client.get("/evaluation").get_data(as_text=True)
        self.assertRegex(performance, r'<a\b[^>]*href="/evaluation"[^>]*aria-current="page"')

    def test_dashboard_assets_are_served_by_packaged_application(self):
        dashboard = self.client.get("/").get_data(as_text=True)
        for path, media_types in (
            ("/static/style.css", ("text/css",)),
            ("/static/app-ui.js", ("text/javascript", "application/javascript")),
            ("/static/favicon.png", ("image/png",)),
        ):
            with self.subTest(path=path):
                self.assertIn(path, dashboard)
                with self.client.get(path) as response:
                    self.assertEqual(response.status_code, 200)
                    self.assertIn(response.mimetype, media_types)
                    self.assertTrue(response.data)

    def test_upload_validate_and_enforce_source_byte_limit(self):
        with patch.object(app, "sast") as sast:
            extension = self.upload(b"x = 1\n", "fixture.txt")
            syntax = self.upload(b"x = '\xFF'\n")
            too_large = self.upload(b"#" * (app.MAX_SOURCE_BYTES + 1))
            self.assertIn(b"Upload a Python .py file.", extension.data)
            self.assertIn(b"valid Python source", syntax.data)
            self.assertEqual(too_large.status_code, 413)
            sast.assert_not_called()

            sast.return_value = []
            exact = b"#" * app.MAX_SOURCE_BYTES
            self.assertEqual(self.upload(exact).status_code, 302)
            sast.assert_called_once_with(exact.decode(), exact)
        with app.db() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM scans").fetchone()[0], 1)

    def test_real_static_upload_merge_and_exports(self):
        source = b"# coding: latin-1\n# caf\xe9\npassword = 'fictional-test-value'\n"
        response = self.upload(source, "fixture.py")
        self.assertEqual(response.status_code, 302)
        report_url = response.headers["Location"]
        scan_id = report_url.rsplit("/", 1)[1]
        report = self.client.get(report_url)
        self.assertEqual(report.status_code, 200)
        self.assertIn(b"SYNTEX AST + Bandit", report.data)
        self.assertNotIn(b"fictional-test-value", report.data)
        history = self.client.get("/").data
        self.assertIn(b"fixture.py", history)
        self.assertIn(b'role="region" aria-labelledby="scan-history" tabindex="0"', history)
        self.assertIn(b'<th scope="col">Target</th>', history)

        update = {"token": self.csrf_token(), "index": "0", "status": "Confirmed"}
        self.assertEqual(self.client.post(report_url, data={**update, "index": "5"}).status_code, 400)
        saved = self.client.post(report_url, data=update)
        self.assertEqual(saved.status_code, 302)
        self.assertEqual(saved.headers["Location"], f"{report_url}#finding-1")
        self.assertIn(b"Review saved.", self.client.get(report_url).data)
        export = self.client.get(f"/export/{scan_id}")
        self.assertTrue(export.is_json)
        self.assertIn(f"syntex-{scan_id}.json", export.headers["Content-Disposition"])
        data = export.get_json()
        self.assertEqual(data["kind"], "SAST")
        self.assertTrue(data["created_at"].endswith("+00:00"))
        self.assertEqual(len(data["findings"]), 1)
        finding = data["findings"][0]
        self.assertEqual(
            (finding["cwe"], finding["line"], finding["status"]),
            ("CWE-259", 3, "Confirmed"),
        )
        self.assertNotIn(b"fictional-test-value", export.data)

        with patch.object(rl_config, "pageCompression", 0):
            pdf = self.client.get(f"/export/{scan_id}/pdf")
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertIn(f"syntex-{scan_id}.pdf", pdf.headers["Content-Disposition"])
        self.assertTrue(pdf.data.startswith(b"%PDF-"))
        self.assertIn(b"CWE-259", pdf.data)
        self.assertIn(b"Confirmed", pdf.data)
        self.assertTrue(pdf.data.rstrip().endswith(b"%%EOF"))

    def test_malformed_python_and_escaped_report_output(self):
        malformed = self.upload(b"def broken(:\n")
        self.assertIn(b"valid Python source", malformed.data)
        with app.db() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM scans").fetchone()[0], 0)

        title = "Literal <b>formatting</b> & text"
        scan = self.add_scan([{"title": title, "risk": "Low", "fix": title, "evidence": title}])
        report = self.client.get(f"/report/{scan}")
        self.assertIn(b"Literal &lt;b&gt;formatting&lt;/b&gt; &amp; text", report.data)
        self.assertNotIn(title.encode(), report.data)
        self.assertEqual(self.client.get(f"/export/{scan}").get_json()["findings"][0]["title"], title)
        self.assertTrue(self.client.get(f"/export/{scan}/pdf").data.startswith(b"%PDF-"))

    def test_legacy_migration_creates_backup_and_preserves_records(self):
        with closing(sqlite3.connect(self.database)) as conn, conn:
            conn.execute("CREATE TABLE scans(id INTEGER PRIMARY KEY, kind TEXT, target TEXT, findings TEXT)")
            conn.execute("INSERT INTO scans VALUES (7, 'DAST', 'legacy', '[]')")

        self.assertEqual(self.client.get("/report/7").status_code, 200)
        record = self.client.get("/export/7").get_json()
        self.assertEqual((record["scan"], record["target"], record["created_at"]), (7, "legacy", None))

        backups = list(self.database.parent.glob("test.db.*.bak"))
        self.assertEqual(len(backups), 1)
        with closing(sqlite3.connect(backups[0])) as conn:
            self.assertEqual(conn.execute("SELECT * FROM scans").fetchone(), (7, "DAST", "legacy", "[]"))
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
        with app.db() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM scans").fetchone()[0], 1)
        self.assertEqual(len(list(self.database.parent.glob("test.db.*.bak"))), 1)

    def test_concurrent_reviews_keep_both_updates(self):
        finding = {"title": "Fixture finding", "risk": "Low", "fix": "Review"}
        scan = self.add_scan([finding, finding])
        started = Barrier(2)

        def update(index, status):
            client = app.app.test_client()
            token = self.csrf_token(client)
            started.wait(timeout=5)
            return client.post(f"/report/{scan}", data={
                "token": token, "index": index, "status": status,
            }).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(update, 0, "Confirmed")
            second = pool.submit(update, 1, "False positive")
            self.assertEqual((first.result(timeout=10), second.result(timeout=10)), (302, 302))

        findings = self.client.get(f"/export/{scan}").get_json()["findings"]
        self.assertEqual([item["status"] for item in findings], ["Confirmed", "False positive"])

    def test_passive_scan_limits_transport_to_lab_and_redacts_values(self):
        token = self.csrf_token()
        with patch.object(passive_dast, "HTTPConnection") as connect:
            for target in ("http://example.invalid/", "http://127.0.0.1:5001/?mode=other"):
                with self.subTest(target=target):
                    result = self.client.post("/", data={"kind": "DAST", "target": target, "token": token})
                    self.assertIn(b"restricted to", result.data)
            connect.assert_not_called()

            conn = connect.return_value
            response = conn.getresponse.return_value
            response.status = 302
            response.headers = HTTPMessage()
            response.headers["Location"] = "http://example.invalid/"
            response.headers["Set-Cookie"] = "demo=placeholder-not-for-report"
            response.headers["Set-Cookie"] = "configured=another-secret; HttpOnly; Secure; SameSite=Strict"
            result = self.client.post("/", data={"kind": "DAST", "target": app.PASSIVE_TARGET, "token": token})
            self.assertEqual(result.status_code, 302)
            scan = result.headers["Location"].rsplit("/", 1)[1]
            data = self.client.get(f"/export/{scan}")
            self.assertNotIn(b"placeholder-not-for-report", data.data)
            self.assertNotIn(b"configured", data.data)
            self.assertIn(b"Cookie missing httponly", data.data)
            self.assertTrue(all(f["response_status"] == 302 for f in data.get_json()["findings"]))
            connect.assert_called_once_with("127.0.0.1", 5001, timeout=5)
            conn.request.assert_called_once_with("GET", "/")
            conn.close.assert_called_once()
            response.close.assert_called_once()
            response.read.assert_not_called()

    def test_passive_timeout_returns_clean_failure_without_record(self):
        with patch.object(passive_dast, "HTTPConnection", side_effect=TimeoutError("private diagnostic")):
            response = self.client.post("/", data={
                "kind": "DAST", "target": app.PASSIVE_TARGET, "token": self.csrf_token(),
            })
        self.assertIn(b"could not complete", response.data)
        self.assertNotIn(b"private diagnostic", response.data)
        with app.db() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM scans").fetchone()[0], 0)

    def test_active_report_workflow_uses_mocked_finding(self):
        finding = {
            "title": "<b>Fixture finding</b>", "evidence": "<b>Observed indicator</b>",
            "risk": "Low", "engine": "SYNTEX Active DAST",
            "status": "Unreviewed", "fix": "Review the recording.",
        }
        target = "http://127.0.0.1:5001/secure/sql?id=1"
        with patch.object(app, "active_scan", return_value=[finding]) as scan:
            response = self.client.post("/", data={
                "kind": "ACTIVE_DAST", "target": target, "token": self.csrf_token(),
            })
            scan.assert_called_once_with(target)
        self.assertEqual(response.status_code, 302)
        page = self.client.get(response.headers["Location"])
        self.assertIn(b"ACTIVE_DAST", page.data)
        self.assertIn(b"&lt;b&gt;Observed indicator&lt;/b&gt;", page.data)

    def test_evaluation_dashboard_and_json_export_preserve_prior_report(self):
        legacy = evaluation.evaluate_cases("Active DAST", [], None, "Historical results")
        self.results.write_text(json.dumps(legacy), encoding="utf-8")
        self.assertIn(b"Active DAST", self.client.get("/evaluation").data)
        with patch.object(evaluation, "active_scan", side_effect=AssertionError("Unexpected network scan")):
            response = self.client.post("/evaluation", data={"token": self.csrf_token(), "suite": "sast"})
        self.assertEqual(response.status_code, 303)
        page = self.client.get("/evaluation")
        for label in (b"SYNTEX AST", b"Bandit", b"Merged SAST"):
            self.assertIn(label, page.data)
        self.assertIn(b'role="region" aria-labelledby="sast-comparison" tabindex="0"', page.data)
        self.assertIn(b'<th scope="col">Engine</th>', page.data)
        exported = self.client.get("/evaluation/export")
        self.assertEqual(exported.status_code, 200)
        self.assertIn("attachment", exported.headers["Content-Disposition"])
        data = exported.get_json()
        self.assertEqual(data["active_dast"], legacy)
        self.assertEqual([report["completed_tests"] for report in data["sast"]], [8, 8, 8])
        self.assertTrue(all("source" not in case for report in data["sast"] for case in report["results"]))

    def test_invalid_evaluation_files_leave_dashboard_available(self):
        for document in (
            "{",
            "[]",
            '{"sast": "not-a-suite"}',
            '{"active_dast": {"engine": "Active DAST"}}',
            '{"engine": "Active DAST", "metrics": "invalid"}',
        ):
            with self.subTest(document=document):
                self.results.write_text(document, encoding="utf-8")
                page = self.client.get("/evaluation")
                self.assertEqual(page.status_code, 200)
                self.assertIn(b'role="alert"', page.data)
                self.assertEqual(self.client.get("/evaluation/export").status_code, 404)
                self.assertEqual(self.results.read_text(encoding="utf-8"), document)

    def test_evaluation_keeps_healthy_section_and_refreshes_corrupt_suite(self):
        active = evaluation.evaluate_cases("Active DAST", [], None, "Saved lab results")
        static = evaluation.evaluate_cases("SYNTEX AST", [], None, "Static fixture")
        self.results.write_text(json.dumps({
            "active_dast": active,
            "sast": [{**static, "duration": "malformed fixture"}],
        }), encoding="utf-8")

        page = self.client.get("/evaluation")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Saved lab results", page.data)
        self.assertNotIn(b"malformed fixture", page.data)
        self.assertIn(b'role="alert"', page.data)
        exported = self.client.get("/evaluation/export")
        self.assertEqual(exported.status_code, 200)
        self.assertEqual(exported.get_json(), active)

        with patch.object(evaluation_routes, "evaluate_sast", return_value=[static]):
            response = self.client.post("/evaluation", data={
                "token": self.csrf_token(), "suite": "sast",
            })
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.client.get("/evaluation/export").get_json(), {
            "active_dast": active,
            "sast": [static],
        })
        self.assertNotIn(b'role="alert"', self.client.get("/evaluation").data)

    def test_legacy_evaluation_export_retains_original_shape(self):
        active = evaluation.evaluate_cases("Active DAST", [], None, "Saved lab results")
        active.pop("unexpected_findings")
        active.pop("missed_findings")
        self.results.write_text(json.dumps(active), encoding="utf-8")
        downloaded = self.client.get("/evaluation/export")
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.get_json(), active)

    def test_database_unavailable_uses_generic_service_error(self):
        missing_database = self.database.parent / "private-missing-dir" / "test.db"
        with patch.object(app, "DB", missing_database), self.assertLogs(app.app.logger, "WARNING") as logs:
            for url in ("/", "/report/1", "/export/1", "/export/1/pdf"):
                with self.subTest(url=url):
                    response = self.client.get(url)
                    self.assertEqual(response.status_code, 503)
                    self.assertIn(b"Scan storage is temporarily unavailable.", response.data)
                    self.assertNotIn(b"private-missing-dir", response.data)
                    self.assertNotIn(b"Traceback", response.data)
        self.assertNotIn("private-missing-dir", "\n".join(logs.output))

    def test_malformed_saved_findings_fail_without_exposing_stored_text(self):
        for findings in ('{"private-fixture": ', '{"private-fixture": true}', '["private-fixture"]'):
            with self.subTest(findings=findings):
                with app.db() as conn:
                    scan = conn.execute(
                        "INSERT INTO scans(kind, target, findings) VALUES (?, ?, ?)",
                        ("SAST", "fixture.py", findings),
                    ).lastrowid
                for url in (f"/report/{scan}", f"/export/{scan}", f"/export/{scan}/pdf"):
                    response = self.client.get(url)
                    self.assertEqual(response.status_code, 500)
                    self.assertIn(b"This saved scan is unavailable.", response.data)
                    self.assertNotIn(b"private-fixture", response.data)
                    self.assertNotIn(b"Traceback", response.data)
                with app.db() as conn:
                    saved = conn.execute("SELECT findings FROM scans WHERE id = ?", (scan,)).fetchone()
                    self.assertEqual(saved["findings"], findings)


class EngineTests(unittest.TestCase):
    def test_lab_landing_page_loads_without_scanning(self):
        response = lab.app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SYNTEX", response.data)

    def test_bandit_timeout_is_reported(self):
        with patch.object(static_analysis.subprocess, "run", side_effect=subprocess.TimeoutExpired("bandit", 30)) as run:
            with self.assertRaisesRegex(ValueError, "time limit"):
                static_analysis.bandit_scan("x = 1")
        self.assertIs(run.call_args.kwargs["shell"], False)
        self.assertEqual(run.call_args.kwargs["timeout"], 30)
        self.assertFalse(Path(run.call_args.kwargs["cwd"]).exists())

    def test_active_target_and_parameter_rejections_require_no_network(self):
        accepted = "http://127.0.0.1:5001/secure/sql?id=1"
        self.assertEqual(active_dast.validate_parameters(accepted)[1], {"id": ["1"]})
        for target in (
            "http://example.invalid:5001/secure/sql?id=1",
            "http://localhost:5001/secure/sql?id=1",
            "http://127.0.0.1:5000/secure/sql?id=1",
            "http://user@127.0.0.1:5001/secure/sql?id=1",
            "http://127.0.0.1:5001/other?id=1",
            accepted + "#other",
            accepted + "&id=2",
            accepted + "&other=2",
            "http://127.0.0.1:5001/secure/sql?q=value",
            accepted + "x" * active_dast.MAX_TARGET_LENGTH,
        ):
            with self.subTest(target=target[:100]), self.assertRaises(ValueError):
                active_dast.validate_parameters(target)

    def test_active_response_limit_encoding_and_redirects(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.encoding = "utf-8"
        response.status_code = 200
        response.headers = {}
        response.is_redirect = False
        response.iter_content.return_value = [b"x" * active_dast.MAX_RESPONSE_BYTES]
        bounded = active_dast._bound_response(response)
        self.assertEqual(len(bounded.text), active_dast.MAX_RESPONSE_BYTES)
        self.assertEqual(bounded.status_code, 200)
        response.iter_content.return_value.append(b"y")
        with self.assertRaisesRegex(ValueError, "exceeded"):
            active_dast._bound_response(response)

        response.iter_content.reset_mock()
        response.is_redirect = True
        with self.assertRaisesRegex(ValueError, "redirect"):
            active_dast._bound_response(response)
        response.is_redirect = False
        response.headers = {"Content-Encoding": "gzip"}
        with self.assertRaisesRegex(ValueError, "encoding"):
            active_dast._bound_response(response)
        response.iter_content.assert_not_called()

    def test_evaluation_accounts_for_wrong_location_and_unexpected_findings(self):
        finding = {"cwe": "CWE-259", "line": 5}
        case = {"name": "Fixture", "cwe": "CWE-259", "line": 4, "expected": True}
        misplaced = evaluation.score_case(case, [finding])
        self.assertEqual(misplaced["classification"], "False Negative")
        self.assertTrue(misplaced["missed_finding"])
        self.assertEqual(misplaced["unexpected_findings"], [finding])
        secure = evaluation.score_case({**case, "expected": False}, [finding])
        self.assertEqual(secure["classification"], "False Positive")
        correct = {**finding, "line": 4}
        noisy = evaluation.score_case(case, [correct, finding])
        self.assertEqual((noisy["classification"], noisy["status"]), ("True Positive", "FAIL"))

    def test_evaluation_errors_are_excluded_from_metrics(self):
        case = {"name": "Fixture", "cwe": "CWE-259", "line": 4, "expected": False}

        def unreachable(_):
            raise TimeoutError("fixture timeout")

        report = evaluation.evaluate_cases("Fixture engine", [case], unreachable, "test only")
        self.assertEqual((report["total_tests"], report["completed_tests"], report["errors"]), (1, 0, 1))
        self.assertEqual(report["failed_tests"], 0)
        self.assertTrue(all(value is None for value in report["metrics"].values()))
        self.assertEqual(report["results"][0]["status"], "ERROR")

    def test_active_evaluation_uses_four_cases_with_mocked_lab_results(self):
        results = [[{"cwe": case["cwe"]}] if case["expected"] else [] for case in evaluation.TEST_CASES]
        with patch.object(evaluation, "active_scan", side_effect=results) as scan:
            report = evaluation.evaluate()
        self.assertEqual(scan.call_count, 4)
        self.assertEqual(report["passed_tests"], 4)
        self.assertEqual(report["confusion_matrix"], {
            "true_positive": 2, "true_negative": 2, "false_positive": 0, "false_negative": 0,
        })


if __name__ == "__main__":
    unittest.main()
