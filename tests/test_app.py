import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from unittest.mock import patch

import app as incident_app
from cryptography.fernet import Fernet


class FakeHindsight:
    configured = True

    def __init__(self):
        self.retained = []

    def recall(self, query):
        return [{"text": "A verified prior resolution for a matching case.", "type": "experience"}]

    def reflect(self, query, context):
        return {"text": "Past incident evidence may be relevant."}

    def retain(self, content, document_id):
        self.retained.append({"content": content, "document_id": document_id})

    def history(self, query):
        return self.recall(query)


class IncidentApiTests(unittest.TestCase):
    def setUp(self):
        self.environment_patch = patch.dict(
            os.environ,
            {
                "GEMINI_API_KEY": "",
                "GEMINI_MODEL": "",
                "HINDSIGHT_BASE_URL": "",
                "HINDSIGHT_API_KEY": "",
                "HINDSIGHT_BANK_ID": "",
            },
        )
        self.environment_patch.start()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = incident_app.create_app(
            {
                "TESTING": True,
                "DATABASE": str(Path(self.temp_dir.name) / "test.db"),
                "INTEGRATION_ENCRYPTION_KEY": Fernet.generate_key().decode("ascii"),
                "INTEGRATION_SETTINGS_PASSWORD": "test-settings-password",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()
        self.environment_patch.stop()

    def create_incident(self):
        return self.client.post(
            "/api/incidents",
            json={
                "title": "Repeated authentication failures",
                "incident_type": "Authentication anomaly",
                "severity": "High",
                "description": "Several failed logins observed.",
                "error_messages": ["authentication failed"],
            },
        )

    def test_dashboard_starts_empty_and_counts_are_numeric(self):
        response = self.client.get("/api/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["counts"]["total"], 0)
        self.assertEqual(response.json["counts"]["active"], 0)

    def test_health_detail_history_and_event_endpoints(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertNotIn("api_key", json.dumps(health.json).lower())
        created = self.create_incident().json
        incident_id = created["incident_id"]
        updated = self.client.patch(
            f"/api/incidents/{incident_id}",
            json={"status": "Investigating", "severity": "Critical"},
        )
        self.assertEqual(updated.status_code, 200)
        detail = self.client.get(f"/api/incidents/{incident_id}")
        self.assertEqual(detail.json["status"], "Investigating")
        self.assertEqual(detail.json["severity"], "Critical")
        events = self.client.get(f"/api/incidents/{incident_id}/events")
        self.assertEqual(events.status_code, 200)
        self.assertEqual([event["event_type"] for event in events.json["events"]], ["created", "updated"])
        self.assertEqual(self.client.get("/api/incidents/IR-missing").status_code, 404)
        with patch.object(incident_app, "hindsight_service", return_value=FakeHindsight()):
            memory = self.client.get("/api/hindsight/history")
        self.assertEqual(memory.status_code, 200)
        self.assertEqual(memory.json["memories"][0]["type"], "experience")

    def test_integration_settings_page_and_banner_link_are_wired(self):
        page = self.client.get("/")
        settings_page = self.client.get("/settings")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(settings_page.status_code, 200)
        self.assertIn(b'data-initial-view="overview"', page.data)
        self.assertIn(b'data-initial-view="settings"', settings_page.data)
        self.assertIn(b'data-open-view="settings"', page.data)
        self.assertIn(b'id="settings-view"', page.data)
        self.assertIn(b'data-view="settings"', page.data)
        self.assertIn(b'id="save-settings"', page.data)
        self.assertIn(b'data-test-provider="gemini"', page.data)
        self.assertIn(b'data-test-provider="hindsight"', page.data)

    def test_configuration_save_encrypts_secrets_and_never_returns_them(self):
        secret_gemini = "gemini-secret-test-12345"
        secret_hindsight = "hindsight-secret-test-67890"
        payload = {
            "gemini_api_key": secret_gemini,
            "gemini_model": "gemini-2.5-flash",
            "hindsight_base_url": "https://api.hindsight.ai",
            "hindsight_bank_id": "soc-bank-01",
            "hindsight_api_key": secret_hindsight,
        }
        denied = self.client.put("/api/integrations/config", json=payload)
        self.assertEqual(denied.status_code, 401)
        response = self.client.put(
            "/api/integrations/config",
            json=payload,
            headers={"X-Settings-Password": "test-settings-password"},
        )
        self.assertEqual(response.status_code, 200)
        serialized = response.get_data(as_text=True)
        self.assertNotIn(secret_gemini, serialized)
        self.assertNotIn(secret_hindsight, serialized)
        self.assertTrue(response.json["services"]["gemini"]["key_saved"])
        self.assertTrue(response.json["services"]["hindsight"]["api_key_saved"])
        saved = Path(self.app.config["INTEGRATION_CONFIG_PATH"]).read_text(
            encoding="ascii"
        )
        self.assertNotIn(secret_gemini, saved)
        self.assertNotIn(secret_hindsight, saved)
        reread = self.client.get("/api/integrations/config")
        self.assertEqual(reread.json["services"]["hindsight"]["bank_id"], "soc-bank-01")
        self.assertEqual(reread.json["services"]["gemini"]["status"], "Disconnected")

    def test_blank_saved_hindsight_location_uses_environment_fallback(self):
        stored_api_key = "stored-hindsight-test-key"
        with self.app.app_context():
            incident_app._integration_config_store().save(
                {
                    "hindsight_base_url": "",
                    "hindsight_bank_id": "",
                    "hindsight_api_key": stored_api_key,
                }
            )

        with patch.dict(
            os.environ,
            {
                "HINDSIGHT_BASE_URL": "https://api.hindsight.ai",
                "HINDSIGHT_BANK_ID": "environment-bank",
                "HINDSIGHT_API_KEY": "environment-hindsight-test-key",
            },
        ):
            response = self.client.get("/api/integrations/config")

        self.assertEqual(response.status_code, 200)
        hindsight = response.json["services"]["hindsight"]
        self.assertTrue(hindsight["configured"])
        self.assertEqual(hindsight["base_url"], "https://api.hindsight.ai")
        self.assertEqual(hindsight["bank_id"], "environment-bank")
        self.assertTrue(hindsight["api_key_saved"])
        self.assertNotIn(stored_api_key, response.get_data(as_text=True))
        with self.app.app_context():
            self.assertEqual(
                incident_app.get_integration_config()["hindsight_api_key"],
                stored_api_key,
            )

    def test_settings_validate_hindsight_url_and_require_hindsight_bank(self):
        headers = {"X-Settings-Password": "test-settings-password"}
        invalid_url = self.client.put(
            "/api/integrations/config",
            json={"hindsight_base_url": "http://example.com"},
            headers=headers,
        )
        self.assertEqual(invalid_url.status_code, 400)
        missing_bank = self.client.put(
            "/api/integrations/config",
            json={"hindsight_base_url": "https://api.hindsight.ai"},
            headers=headers,
        )
        self.assertEqual(missing_bank.status_code, 200)
        self.assertFalse(missing_bank.json["services"]["hindsight"]["configured"])

    def test_gemini_connection_status_requires_successful_real_request(self):
        headers = {"X-Settings-Password": "test-settings-password"}
        disconnected = self.client.post(
            "/api/integrations/test/gemini", headers=headers
        )
        self.assertEqual(disconnected.status_code, 200)
        self.assertEqual(disconnected.json["status"], "Disconnected")
        saved = self.client.put(
            "/api/integrations/config",
            json={"gemini_api_key": "test-gemini-api-key"},
            headers=headers,
        )
        self.assertEqual(saved.status_code, 200)
        failure = Mock()
        failure.ok = False
        failure.status_code = 403
        failure.json.return_value = {"error": {"message": "API key is invalid"}}
        with patch.object(incident_app.requests, "post", return_value=failure):
            rejected = self.client.post(
                "/api/integrations/test/gemini", headers=headers
            )
        self.assertEqual(rejected.status_code, 502)
        self.assertEqual(rejected.json["status"], "Error")
        self.assertEqual(self.client.get("/api/health").json["integrations"]["gemini_status"], "Error")

        success = Mock()
        success.ok = True
        success.json.return_value = {
            "candidates": [{"content": {"parts": [{"text": "OK"}]}}]
        }
        with patch.object(incident_app.requests, "post", return_value=success):
            connected = self.client.post(
                "/api/integrations/test/gemini", headers=headers
            )
        self.assertEqual(connected.status_code, 200)
        self.assertEqual(connected.json["status"], "Connected")
        self.assertNotIn("test-gemini-api-key", connected.get_data(as_text=True))
        self.assertTrue(self.client.get("/api/health").json["integrations"]["gemini"])
        second_app = incident_app.create_app(
            {
                "TESTING": True,
                "DATABASE": self.app.config["DATABASE"],
                "INTEGRATION_CONFIG_PATH": self.app.config["INTEGRATION_CONFIG_PATH"],
                "INTEGRATION_ENCRYPTION_KEY": self.app.config["INTEGRATION_ENCRYPTION_KEY"],
                "INTEGRATION_SETTINGS_PASSWORD": "test-settings-password",
            }
        )
        self.assertEqual(
            second_app.test_client().get("/api/health").json["integrations"]["gemini_status"],
            "Connected",
        )
        changed = self.client.put(
            "/api/integrations/config",
            json={"gemini_api_key": "replacement-gemini-key"},
            headers=headers,
        )
        self.assertEqual(changed.status_code, 200)
        self.assertEqual(
            self.client.get("/api/health").json["integrations"]["gemini_status"],
            "Disconnected",
        )

    def test_gemini_investigation_http_errors_never_return_api_key(self):
        secret = "sensitive-gemini-test-key"
        response = Mock()
        response.raise_for_status.side_effect = incident_app.requests.HTTPError(
            f"HTTP 403 https://generativelanguage.googleapis.com/generate?key={secret}",
            response=response,
        )
        response.json.return_value = {"error": {"message": "API key invalid"}}
        with (
            patch.object(
                incident_app,
                "get_integration_config",
                return_value={
                    "gemini_api_key": secret,
                    "gemini_model": "gemini-2.5-flash",
                },
            ),
            patch.object(incident_app.requests, "post", return_value=response),
            self.assertRaises(incident_app.IntegrationError) as raised,
        ):
            incident_app.investigate_with_gemini({}, {}, [], None)
        self.assertNotIn(secret, str(raised.exception))

    def test_hindsight_connected_status_comes_from_actual_client_recall(self):
        headers = {"X-Settings-Password": "test-settings-password"}
        saved = self.client.put(
            "/api/integrations/config",
            json={
                "hindsight_base_url": "https://api.hindsight.ai",
                "hindsight_bank_id": "incident-bank",
                "hindsight_api_key": "test-hindsight-api-key",
            },
            headers=headers,
        )
        self.assertEqual(saved.status_code, 200)

        class ConnectedHindsight:
            def __init__(self, **_kwargs):
                self.recalled = False

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def recall(self, **kwargs):
                self.recalled = True
                self.query = kwargs["query"]
                return Mock(results=[])

        with patch("hindsight_client.Hindsight", ConnectedHindsight):
            connected = self.client.post(
                "/api/integrations/test/hindsight", headers=headers
            )
        self.assertEqual(connected.status_code, 200)
        self.assertEqual(connected.json["status"], "Connected")
        self.assertNotIn("test-hindsight-api-key", connected.get_data(as_text=True))
        self.assertTrue(self.client.get("/api/health").json["integrations"]["hindsight"])

    def test_hindsight_incomplete_and_failed_tests_never_claim_connected(self):
        headers = {"X-Settings-Password": "test-settings-password"}
        saved = self.client.put(
            "/api/integrations/config",
            json={"hindsight_base_url": "https://api.hindsight.ai"},
            headers=headers,
        )
        self.assertEqual(saved.status_code, 200)
        incomplete = self.client.post(
            "/api/integrations/test/hindsight", headers=headers
        )
        self.assertEqual(incomplete.json["status"], "Disconnected")
        self.assertIn("bank ID", incomplete.json["message"])

        self.client.put(
            "/api/integrations/config",
            json={
                "hindsight_base_url": "https://api.hindsight.ai",
                "hindsight_bank_id": "incident-bank",
                "hindsight_api_key": "test-hindsight-api-key",
            },
            headers=headers,
        )

        class OfflineHindsight:
            def __init__(self, **_kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def recall(self, **_kwargs):
                raise incident_app.aiohttp.ClientConnectionError("service unavailable")

        with patch("hindsight_client.Hindsight", OfflineHindsight):
            failed = self.client.post(
                "/api/integrations/test/hindsight", headers=headers
            )
        self.assertEqual(failed.status_code, 502)
        self.assertEqual(failed.json["status"], "Error")
        self.assertEqual(
            self.client.get("/api/health").json["integrations"]["hindsight_status"],
            "Error",
        )


    def test_incident_creation_validates_fields_and_assigns_id(self):
        invalid = self.client.post("/api/incidents", json={"title": "Missing fields"})
        self.assertEqual(invalid.status_code, 400)
        invalid_severity = self.client.post(
            "/api/incidents",
            json={
                "title": "Invalid severity",
                "incident_type": "Network anomaly",
                "severity": [],
            },
        )
        self.assertEqual(invalid_severity.status_code, 400)
        response = self.create_incident()
        self.assertEqual(response.status_code, 201)
        self.assertRegex(response.json["incident_id"], r"^IR-\d{8}-[A-F0-9]{8}$")
        self.assertEqual(response.json["resolution_status"], "unverified")
        dashboard = self.client.get("/api/dashboard").json
        self.assertEqual(dashboard["counts"]["active"], 1)

    def test_log_upload_rejects_bad_extension_and_parses_patterns(self):
        bad = self.client.post(
            "/api/logs/analyze",
            data={"file": (io.BytesIO(b"#!/bin/sh\n"), "run.sh")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad.status_code, 400)
        good = self.client.post(
            "/api/logs/analyze",
            data={"file": (io.BytesIO(b"Failed password for user\nHTTP 503 error\n"), "server.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(good.status_code, 200)
        self.assertEqual(good.json["line_count"], 2)
        self.assertEqual(good.json["counts"]["authentication_failures"], 1)
        self.assertEqual(good.json["counts"]["http_5xx"], 1)

    def test_incident_storage_keeps_counts_not_uploaded_log_excerpts(self):
        created = self.client.post(
            "/api/incidents",
            json={
                "title": "Log parsing privacy check",
                "incident_type": "Authentication anomaly",
                "severity": "Medium",
                "log_analysis": {
                    "line_count": 1,
                    "counts": {"authentication_failures": 1},
                    "findings": [{"line": 1, "text": "Failed password for secret-user"}],
                    "possible_indicators": ["authentication failures"],
                },
            },
        )
        self.assertEqual(created.status_code, 201)
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            stored = db.execute(
                "SELECT log_analysis FROM incidents WHERE incident_id = ?",
                (created.json["incident_id"],),
            ).fetchone()[0]
        finally:
            db.close()
        self.assertNotIn("secret-user", stored)
        self.assertEqual(json.loads(stored)["counts"]["authentication_failures"], 1)

    def test_invalid_utf8_log_is_rejected(self):
        response = self.client.post(
            "/api/logs/analyze",
            data={"file": (io.BytesIO(b"\xff\xfe"), "broken.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)

    def test_resolution_requires_hindsight_and_human_verification(self):
        created = self.create_incident().json
        result = self.client.post(
            f"/api/incidents/{created['incident_id']}/resolve",
            json={
                "root_cause": "Confirmed cause",
                "resolution": "Applied remediation",
                "verification_note": "Monitoring confirms service recovery",
                "verified": True,
            },
        )
        self.assertEqual(result.status_code, 503)
        with patch.object(incident_app, "hindsight_service", return_value=FakeHindsight()):
            denied = self.client.post(
                f"/api/incidents/{created['incident_id']}/resolve",
                json={
                    "root_cause": "Confirmed cause",
                    "resolution": "Applied remediation",
                    "verification_note": "Monitoring confirms service recovery",
                    "verified": False,
                },
            )
        self.assertEqual(denied.status_code, 400)

    def test_resolution_does_not_close_when_hindsight_retain_fails(self):
        class FailingHindsight(FakeHindsight):
            def retain(self, content, document_id):
                raise incident_app.IntegrationError("upstream retain failed")

        created = self.create_incident().json
        with patch.object(incident_app, "hindsight_service", return_value=FailingHindsight()):
            response = self.client.post(
                f"/api/incidents/{created['incident_id']}/resolve",
                json={
                    "root_cause": "Confirmed cause",
                    "resolution": "Applied resolution",
                    "verification_note": "Health check passed",
                    "verified": True,
                },
            )
        self.assertEqual(response.status_code, 502)
        detail = self.client.get(f"/api/incidents/{created['incident_id']}")
        self.assertEqual(detail.json["status"], "Open")
        self.assertEqual(detail.json["resolution_status"], "unverified")

    def test_verified_resolution_is_retained_before_case_is_closed(self):
        fake = FakeHindsight()
        created = self.create_incident().json
        with patch.object(incident_app, "hindsight_service", return_value=fake):
            response = self.client.post(
                f"/api/incidents/{created['incident_id']}/resolve",
                json={
                    "root_cause": "Confirmed upstream configuration error",
                    "resolution": "Restored the approved configuration",
                    "verification_note": "Health checks passed for 30 minutes",
                    "verified": True,
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["status"], "Resolved")
        self.assertEqual(response.json["resolution_status"], "verified")
        self.assertEqual(len(fake.retained), 1)
        self.assertIn("VERIFIED by a human analyst", fake.retained[0]["content"])
        self.assertEqual(fake.retained[0]["document_id"], created["incident_id"])

    def test_creation_uses_live_memory_context_and_retains_incident_summary(self):
        fake = FakeHindsight()
        received = {}

        def fake_investigation(incident, logs, memories, reflection):
            received["memories"] = memories
            received["reflection"] = reflection
            return {
                "summary": "Analyst review required.",
                "confirmed_facts": ["Repeated failures were reported."],
                "hypotheses": ["A credential issue may be involved."],
                "investigation_steps": ["Review authentication telemetry."],
                "possible_resolutions": ["No action until the cause is confirmed."],
                "memory_evidence": [memory["text"] for memory in memories],
            }

        with (
            patch.object(incident_app, "hindsight_service", return_value=fake),
            patch.object(incident_app, "investigate_with_gemini", side_effect=fake_investigation),
        ):
            response = self.create_incident()

        self.assertEqual(response.status_code, 201)
        self.assertEqual(received["memories"][0]["type"], "experience")
        self.assertEqual(received["reflection"]["text"], "Past incident evidence may be relevant.")
        self.assertEqual(len(fake.retained), 1)
        self.assertIn("NOT VERIFIED", fake.retained[0]["content"])
        self.assertNotIn("Several failed logins observed", fake.retained[0]["content"])
        self.assertEqual(response.json["ai_analysis"]["memory_evidence"], [
            "A verified prior resolution for a matching case."
        ])

    def test_investigation_can_be_retried_after_integration_setup(self):
        created = self.create_incident().json
        analysis = {
            "summary": "Review the evidence.",
            "confirmed_facts": ["The report contains failed logins."],
            "hypotheses": ["A credential issue is possible."],
            "investigation_steps": ["Compare authorized authentication telemetry."],
            "possible_resolutions": ["Take no action until investigation is complete."],
            "memory_evidence": [],
        }
        with patch.object(incident_app, "gemini_configured", return_value=False):
            unavailable = self.client.post(
                f"/api/incidents/{created['incident_id']}/investigate"
            )
        self.assertEqual(unavailable.status_code, 503)
        fake = FakeHindsight()
        with (
            patch.object(incident_app, "gemini_configured", return_value=True),
            patch.object(incident_app, "hindsight_service", return_value=fake),
            patch.object(incident_app, "investigate_with_gemini", return_value=analysis),
        ):
            response = self.client.post(
                f"/api/incidents/{created['incident_id']}/investigate"
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["ai_analysis"], analysis)
        self.assertEqual(response.json["memory"]["status"], "available")
        self.assertEqual(len(fake.retained), 1)

    def test_status_cannot_be_set_to_resolved_without_verified_workflow(self):
        created = self.create_incident().json
        response = self.client.patch(
            f"/api/incidents/{created['incident_id']}",
            json={"status": "Resolved"},
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
