import json
from urllib.error import HTTPError
import unittest

from scripts.pages_readonly_target import Denied, NoRedirect, project_read, deployment_inventory


class Response:
    status = 200

    def __init__(self, request, payload, redirected=False):
        self.request, self.payload, self.redirected = request, payload, redirected

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def geturl(self):
        return "https://example.invalid" if self.redirected else self.request.full_url

    def read(self, size):
        return json.dumps(self.payload).encode()[:size]


class Transport:
    def __init__(self, payload, redirected=False, status=None):
        self.payload, self.redirected, self.status = payload, redirected, status
        self.calls = []

    def open(self, request, timeout):
        self.calls.append(request)
        if self.status:
            raise HTTPError(request.full_url, self.status, "synthetic error", {}, None)
        return Response(request, self.payload, self.redirected)


class PagesReadonlyTargetTest(unittest.TestCase):
    account = "a" * 32
    token = "synthetic-only"

    def payload(self, slug="vf-ui"):
        return {"success": True, "result": {"name": slug, "subdomain": slug + ".pages.dev",
                                           "production_branch": "main", "source": None}}

    def test_fixed_readonly_targets(self):
        for target, slug in (("D01", "vf-ui"), ("W01", "vf-app")):
            with self.subTest(target=target):
                transport = Transport(self.payload(slug))
                result = project_read(target, self.account, self.token, transport)
                self.assertEqual(result["provider_write"], "NOT_TESTED")
                self.assertEqual(result["project"], slug)
                self.assertEqual(len(transport.calls), 1)
                request = transport.calls[0]
                self.assertEqual(request.method, "GET")
                self.assertEqual(request.full_url, "https://api.cloudflare.com/client/v4/accounts/" +
                                 self.account + "/pages/projects/" + slug)
                self.assertNotIn(self.token, json.dumps(result))

    def test_web01_project_identity_and_target(self):
        import hashlib
        for target,slug in (("W01_APP","vf-app"),("W01_DEV","vf-dev")):
            payload=self.payload(slug)
            payload["result"]["id"]="synthetic-project-123"
            result=project_read(target,self.account,self.token,Transport(payload))
            self.assertEqual(result["project"],slug)
            self.assertEqual(result["project_sha256"],hashlib.sha256(b"synthetic-project-123").hexdigest())
            with self.assertRaises(Denied):
                project_read(target,self.account,self.token,Transport(self.payload(slug)))
            other=self.payload("vf-ui")
            other["result"]["id"]="synthetic-project-123"
            with self.assertRaises(Denied):
                project_read(target,self.account,self.token,Transport(other))

    def test_wrong_project_or_git_integration_denied(self):
        for key, value in (("name", "other"), ("subdomain", "other.pages.dev"),
                           ("production_branch", "develop"), ("source", {"type": "github"})):
            payload = self.payload()
            payload["result"][key] = value
            with self.subTest(key=key), self.assertRaises(Denied):
                project_read("D01", self.account, self.token, Transport(payload))

    def test_optional_source_absent_matches_owning_validator(self):
        payload = self.payload()
        del payload["result"]["source"]
        result = project_read("D01", self.account, self.token, Transport(payload))
        self.assertEqual(result["provider_read"], "PASS")
        self.assertEqual(result["provider_write"], "NOT_TESTED")
        for field, value in (("name", "other"), ("subdomain", "other.pages.dev"),
                             ("production_branch", "develop")):
            bad = self.payload()
            del bad["result"]["source"]
            bad["result"][field] = value
            with self.subTest(field=field), self.assertRaises(Denied):
                project_read("D01", self.account, self.token, Transport(bad))

    def test_every_non_null_source_is_denied(self):
        for value in ({}, {"type": "github"}, {"type": "gitlab"}, "", False, [], 0):
            payload = self.payload()
            payload["result"]["source"] = value
            with self.subTest(value=value), self.assertRaises(Denied):
                project_read("D01", self.account, self.token, Transport(payload))

    def test_identity_diagnostics_do_not_disclose_returned_values(self):
        from contextlib import redirect_stdout
        from io import StringIO
        payload = self.payload()
        payload["result"]["name"] = "not-public-returned-value"
        payload["result"]["source"] = {"config": "private-returned-value"}
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(Denied):
            project_read("D01", self.account, self.token, Transport(payload))
        self.assertEqual(output.getvalue().strip(),
                         "PROJECT_IDENTITY_FIELDS:NAME=DENIED;NATIVE_HOST=PASS;MAIN_BRANCH=PASS;SOURCE=NON_NULL")

    def test_wrong_target_and_missing_credential_denied_before_request(self):
        transport = Transport(self.payload())
        for target, account, token in (("other", self.account, self.token),
                                       ("D01", "not-account", self.token),
                                       ("D01", self.account, "")):
            with self.assertRaises(Denied):
                project_read(target, account, token, transport)
        self.assertEqual(transport.calls, [])

    def test_read_denial_no_retries(self):
        for status in (301, 401, 403, 404, 500):
            transport = Transport(self.payload(), status=status)
            with self.assertRaisesRegex(Denied, f"PROVIDER_HTTP_{status}"):
                project_read("D01", self.account, self.token, transport)
            self.assertEqual(len(transport.calls), 1)

    def test_redirect_never_accepted(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid"))
        with self.assertRaises(Denied):
            project_read("D01", self.account, self.token, Transport(self.payload(), redirected=True))


    def test_deployment_inventory_exact_native_only(self):
        payload = {"success": True, "result": [{"id": "one", "url": "https://abc.vf-ui.pages.dev",
                   "aliases": ["https://vf-ui.pages.dev", "https://custom.example"]}],
                   "result_info": {"page": 1, "total_pages": 1, "total_count": 1}}
        transport = Transport(payload)
        self.assertEqual(deployment_inventory("D01", self.account, self.token, expected_id="one", opener=transport), 1)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(transport.calls[0].method, "GET")
        self.assertTrue(transport.calls[0].full_url.endswith("/pages/projects/vf-ui/deployments"))

    def test_deployment_inventory_wrong_native_and_canonical_denied(self):
        for url in ("http://abc.vf-ui.pages.dev", "abc.vf-ui.pages.dev",
                    "https://abc.vf-app.pages.dev", "https://user@abc.vf-ui.pages.dev"):
            payload = {"success": True, "result": [{"id": "one", "url": url}]}
            with self.subTest(url=url), self.assertRaises(Denied):
                deployment_inventory("D01", self.account, self.token, opener=Transport(payload))
        payload = {"success": True, "result": [{"id": "one", "url": "https://abc.vf-ui.pages.dev"}]}
        with self.assertRaisesRegex(Denied, "CANONICAL_NOT_IN_PROVIDER_LIST"):
            deployment_inventory("D01", self.account, self.token, expected_id="other", opener=Transport(payload))

    def test_provider_owner_marker_replay_is_denied(self):
        marker="VF-S03-FIXED-OWNER-123"
        payload={"success":True,"result":[{"id":"one","url":"https://abc.vf-ui.pages.dev",
                 "deployment_trigger":{"metadata":{"commit_message":marker}}}],
                 "result_info":{"page":1,"total_pages":1,"total_count":1}}
        with self.assertRaisesRegex(Denied,"PROVIDER_OWNER_REQUEST_ALREADY_CONSUMED"):
            deployment_inventory("D01",self.account,self.token,opener=Transport(payload),reject_marker=marker)
        self.assertEqual(deployment_inventory("D01",self.account,self.token,opener=Transport(payload),
                                             reject_marker="VF-S03-FIXED-OWNER-124"),1)

    def test_rollback_historical_exact_source(self):
        row={"id":"fixture-123","url":"https://abc.vf-dev.pages.dev","environment":"production",
             "is_skipped":False,"latest_stage":{"status":"success"},
             "deployment_trigger":{"type":"ad_hoc","metadata":{"branch":"main","commit_hash":"a"*40}}}
        payload={"success":True,"result":[row]}
        self.assertEqual(deployment_inventory("W01_DEV",self.account,self.token,expected_id=row["id"],
                         expected_source="a"*40,opener=Transport(payload)),1)
        with self.assertRaisesRegex(Denied,"ROLLBACK_HISTORICAL_SOURCE"):
            deployment_inventory("W01_DEV",self.account,self.token,expected_id=row["id"],
                         expected_source="b"*40,opener=Transport(payload))
        with self.assertRaises(Denied):
            deployment_inventory("W01_APP",self.account,self.token,expected_id=row["id"],
                         expected_source="a"*40,opener=Transport(payload))

    def test_deployment_inventory_403_never_retried(self):
        transport = Transport({}, status=403)
        with self.assertRaisesRegex(Denied, "PROVIDER_HTTP_403"):
            deployment_inventory("D01", self.account, self.token, opener=transport)
        self.assertEqual(len(transport.calls), 1)


    def test_fixed_web01_manual_sync_receipt(self):
        from copy import deepcopy
        from unittest.mock import patch
        from scripts.pages_readonly_target import web01_manual_sync_receipt
        fingerprint = "ac1b47017daf7f332b85f5cc256d39af09c9651d92fb8c73d132cb2bf3f36d17"
        source = "b89fadf812a97bd4b3f56a5d439d3e963a3ca95b"
        marker = "VF-S03-APP-MANUAL-52786162177"
        ident = "12345678-1234-1234-1234-123456789abc"
        payload = self.payload("vf-app")
        payload["result"]["id"] = "synthetic-project-123"
        payload["result"]["canonical_deployment"] = {
            "id": ident, "environment": "production", "is_skipped": False,
            "latest_stage": {"status": "success"},
            "deployment_trigger": {"type": "ad_hoc", "metadata": {
                "branch": "main", "commit_hash": source, "commit_message": marker}}}
        with patch("scripts.pages_readonly_target.project_identity", return_value=fingerprint):
            transport = Transport(payload)
            ordinary = project_read("W01_APP", self.account, self.token, transport)
            self.assertNotIn("web01_manual_sync_identity", ordinary)
            receipt = project_read("W01_APP", self.account, self.token, transport,
                                   include_manual_identity=True)["web01_manual_sync_identity"]
            self.assertEqual(receipt, {"status": "MATCHED", "deployment_id": ident,
                                       "source": source, "marker": marker})
            self.assertTrue(all(r.method == "GET" for r in transport.calls))
            for key, value, reason in (("id", "8e53e9ab-4597-40b3-ae48-5014b44de5f5", "DEPLOYMENT_ID"),
                                        ("id", "not-an-id", "DEPLOYMENT_ID"),
                                        ("environment", "preview", "CANONICAL_STATUS"),
                                        ("is_skipped", True, "CANONICAL_STATUS"),
                                        ("latest_stage", {"status": "failure"}, "CANONICAL_STATUS")):
                bad = deepcopy(payload["result"])
                bad["canonical_deployment"][key] = value
                self.assertEqual(web01_manual_sync_receipt(bad), {"status": "NOT_MATCHED", "reason": reason})
            for key, value, reason in (("branch", "dev", "CANONICAL_SOURCE"),
                                        ("commit_hash", "b"*40, "CANONICAL_SOURCE"),
                                        ("commit_message", "unreviewed-private-value", "MANUAL_MARKER")):
                bad = deepcopy(payload["result"])
                bad["canonical_deployment"]["deployment_trigger"]["metadata"][key] = value
                self.assertEqual(web01_manual_sync_receipt(bad), {"status": "NOT_MATCHED", "reason": reason})
            bad = deepcopy(payload["result"])
            del bad["canonical_deployment"]
            self.assertEqual(web01_manual_sync_receipt(bad), {"status": "NOT_MATCHED", "reason": "CANONICAL_ABSENT"})
        self.assertEqual(web01_manual_sync_receipt(payload["result"]), {"status": "NOT_MATCHED", "reason": "PROJECT_IDENTITY"})

    def test_manual_sync_main_requires_exact_inventory(self):
        import os
        from unittest.mock import patch
        from contextlib import redirect_stdout
        from io import StringIO
        from scripts.pages_readonly_target import main
        receipt = {"status": "MATCHED", "deployment_id": "12345678-1234-1234-1234-123456789abc",
                   "source": "b89fadf812a97bd4b3f56a5d439d3e963a3ca95b",
                   "marker": "VF-S03-APP-MANUAL-52786162177"}
        result = {"web01_manual_sync_identity": receipt}
        with patch.dict(os.environ, {"CLOUDFLARE_ACCOUNT_ID": self.account, "CLOUDFLARE_API_TOKEN": self.token}), \
             patch("sys.argv", ["pages_readonly_target.py", "W01_APP"]), \
             patch("scripts.pages_readonly_target.project_read", return_value=result), \
             patch("scripts.pages_readonly_target.deployment_inventory", return_value=1) as inv, \
             redirect_stdout(StringIO()) as out:
            self.assertEqual(main(), 0)
            inv.assert_called_once_with("W01_APP", self.account, self.token, allow_empty=False,
                                        expected_id=receipt["deployment_id"], expected_source=receipt["source"])
            self.assertEqual(json.loads(out.getvalue())["web01_manual_sync_identity"], receipt)

if __name__ == "__main__":
    unittest.main()
