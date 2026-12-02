"""Validate the OpenAPI management API contract."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ManagementAPISchemaTests(unittest.TestCase):
    def test_openapi_contract_valid_and_scoped(self):
        schema_path = ROOT / "schemas" / "management-api.v1.json"
        doc = json.loads(schema_path.read_text())
        self.assertEqual(doc["openapi"], "3.1.0")
        self.assertIn("paths", doc)
        required_paths = {
            "/api/v1/auth/login",
            "/api/v1/auth/logout",
            "/api/v1/auth/session",
            "/api/v1/status",
            "/api/v1/doctor",
            "/api/v1/access",
            "/api/v1/access/lockdown",
            "/api/v1/access/unlock",
            "/api/v1/backup/run",
            "/api/v1/backup/restore-verify",
            "/api/v1/updates/plan",
            "/api/v1/updates/apply",
            "/api/v1/logs",
            "/api/v1/audit",
            "/api/v1/nodes",
            "/api/v1/placement/recommend",
        }
        self.assertTrue(required_paths.issubset(set(doc["paths"].keys())))
        schemes = doc["components"]["securitySchemes"]
        self.assertIn("bearerAuth", schemes)
        self.assertIn("cookieAuth", schemes)
        self.assertIn("csrfHeader", schemes)
