"""Check the local schema contract alongside the Go parser tests."""
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMA = Path(__file__).resolve().parents[1] / "schemas/v1alpha1.json"


class InitialConfiguration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema = json.loads(SCHEMA.read_text())
        if schema["$schema"] != Draft202012Validator.META_SCHEMA["$id"]:
            raise ValueError("the config contract requires JSON Schema draft 2020-12")
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def test_remote_default(self):
        networking = self.validator.schema["properties"]["networking"]
        enabled = networking["properties"]["remote"]["properties"]["enabled"]
        self.assertIs(enabled["default"], False)

    def test_local_intent(self):
        base = {
            "apiVersion": "vaultops.io/v1alpha1",
            "metadata": {"name": "fixture"},
            "deployment": {"location": "local", "runtime": "compose"},
        }
        for item in ({}, {"networking": {}}, {"networking": {"remote": {"enabled": False}}},
                     {"networking": {"privateCIDR": "10.80.0.0/23"}},
                     {"networking": {"lanAddress": "192.168.40.10"}},
                     {"networking": {"local": {"hostname": "vault.example.com", "requireWanIndependence": True},
                                     "remote": {"enabled": True, "provider": "cloudflare",
                                                "hostname": "vault.example.com",
                                                "tunnelID": "11111111-2222-3333-4444-555555555555",
                                                "credentialsFile": "/etc/vaultops/cf-tunnel.json"}}},
                     {"database": {"engine": "postgres", "passwordFile": "/etc/vaultops/db-pw"}},
                     {"backup": {"schedule": "hourly",
                                 "retention": {"hourly": 12, "daily": 14, "weekly": 4, "monthly": 6},
                                 "verification": {"schedule": "weekly"},
                                 "remote": {"provider": "r2",
                                            "endpoint": "https://acct.r2.cloudflarestorage.com",
                                            "bucket": "vaultops-backups",
                                            "prefix": "home/prod",
                                            "credentialsFile": "/etc/vaultops/r2.env"}}},
                     {"networking": {"outbound": {"updates": True, "offsiteBackups": False,
                                                  "notifications": True, "push": False}},
                      "updates": {"policy": "unattended-patch"},
                      "notifications": {"ntfy": {"url": "https://ntfy.example.com",
                                                 "topic": "vaultops-alerts",
                                                 "tokenFile": "/etc/vaultops/ntfy.tok"}}},
                     {"inventory": {"nodes": [{"id": "laptop", "address": "192.168.1.10", "local": True, "arch": "amd64",
                                               "reserveMemoryMiB": 2048, "storageClass": "nvme", "wiredNetwork": True,
                                               "failureDomain": {"power": "ups-a", "network": "sw1"}},
                                              {"id": "pi", "address": "192.168.1.11", "arch": "arm64", "reserveMemoryMiB": 512,
                                               "ssh": {"user": "vaultops", "port": 22, "keyFile": "/etc/vaultops/id",
                                                       "knownHostsFile": "/etc/vaultops/known_hosts",
                                                       "hostKeyFingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}]},
                      "placement": {"vault": "laptop", "db": "laptop", "backup": "pi"},
                      "networking": {"multihost": {"transport": "wireguard", "overlayCIDR": "10.82.0.0/24"}}}):
            with self.subTest(override=item):
                self.validator.validate(base | item)
        for item in (
            {"apiVersion": "unsupported"},
            {"metadata": {}},
            {"metadata": {"name": ""}},
            {"metadata": {"name": "Home"}},
            {"metadata": {"name": "home-"}},
            {"metadata": {"name": "a" * 41}},
            {"metadata": None},
            {"metadata": {"name": "fixture", "password": "fixture"}},
            {"deployment": {"location": "local", "runtime": "kubernetes"}},
            {"networking": {"remote": {"enabled": True}}},
            {"networking": {"remote": {"enabled": True, "provider": "cloudflare",
                                       "hostname": "home.home.arpa",
                                       "tunnelID": "11111111-2222-3333-4444-555555555555",
                                       "tokenFile": "/etc/vaultops/cf.token"}}},
            {"networking": {"remote": {"enabled": 0}}},
            {"networking": {"remote": {"enabled": "false"}}},
            {"networking": {"privateCIDR": "10.80.0.0/24"}},
            {"networking": {"privateCIDR": ""}},
            {"networking": {"lanAddress": "8.8.8.8"}},
            {"networking": {"lanAddress": "fd00::1"}},
            {"networking": None},
            {"database": {"engine": "mysql"}},
            {"database": {"engine": "sqlite", "passwordFile": "/etc/vaultops/db-pw"}},
            {"backup": {"remote": {"provider": "r2", "endpoint": "http://insecure.example.com",
                                   "bucket": "vaultops-backups", "credentialsFile": "/etc/vaultops/r2.env"}}},
            {"updates": {"policy": "auto"}},
            {"notifications": {"ntfy": {"url": "http://ntfy.example.com", "topic": "vault"}}},
            {"inventory": {"nodes": [{"id": "n1", "address": "8.8.8.8"}]}},
            {"inventory": {"nodes": [{"id": "n1", "address": "192.168.1.10", "arch": "armv7l"}]}},
            {"networking": {"multihost": {"transport": "wireguard", "overlayCIDR": "10.82.0.0/23"}}},
            {"unknown": "fixture"},
        ):
            with self.subTest(override=item):
                self.assertFalse(self.validator.is_valid(base | item))
        for field in base:
            with self.subTest(missing=field):
                self.assertFalse(self.validator.is_valid({k: v for k, v in base.items() if k != field}))
