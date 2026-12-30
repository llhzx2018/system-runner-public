from __future__ import annotations

import importlib.util
import io
import os
from unittest.mock import patch
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_main_push_provenance.py"
SPEC = importlib.util.spec_from_file_location("check_main_push_provenance", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


SHA = "a" * 40


class MainPushProvenanceTests(unittest.TestCase):
    def test_native_read_token_is_bound_to_own_repository_and_not_redirected(self):
        repo = "llhzx2018/core-free-runner-public"
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": repo, "VF_NATIVE_PROVENANCE_TOKEN": "synthetic-test-token"}):
            with patch.object(MODULE.urllib.request, "build_opener") as build:
                opener = build.return_value
                opener.open.return_value = io.BytesIO(b"[]")
                self.assertEqual(MODULE.fetch_commit_pulls(repo, SHA), [])
                req = opener.open.call_args.args[0]
                self.assertEqual(req.full_url, "https://api.github.com/repos/" + repo + "/commits/" + SHA + "/pulls")
                self.assertEqual(req.get_header("Authorization"), "Bearer synthetic-test-token")
                self.assertIsNone(build.call_args.args[0].redirect_request(None, None, 302, None, {}, "https://other.example"))
                with self.assertRaises(ValueError):
                    MODULE.fetch_commit_pulls("llhzx2018/unrelated", SHA)
                self.assertEqual(opener.open.call_count, 1)

    def test_merged_pr_to_main_passes(self):
        def loader(repository: str, sha: str):
            self.assertEqual(repository, "llhzx2018/core-free-runner-public")
            self.assertEqual(sha, SHA)
            return [
                {
                    "merged_at": "2026-08-29T00:00:00Z",
                    "merge_commit_sha": SHA,
                    "base": {"ref": "main"},
                }
            ]

        self.assertEqual(
            MODULE.verify_main_push_provenance(
                "llhzx2018/core-free-runner-public", SHA, loader
            ),
            [],
        )

    def test_empty_associated_prs_are_rejected(self):
        failures = MODULE.verify_main_push_provenance(
            "llhzx2018/core-free-runner-public", SHA, lambda repository, sha: []
        )
        self.assertIn(f"MAIN_PUSH_NOT_FROM_MERGED_PR:{SHA}", failures)

    def test_pr_to_other_base_is_rejected(self):
        failures = MODULE.verify_main_push_provenance(
            "llhzx2018/core-free-runner-public",
            SHA,
            lambda repository, sha: [
                {
                    "merged_at": "2026-08-29T00:00:00Z",
                    "merge_commit_sha": SHA,
                    "base": {"ref": "develop"},
                }
            ],
        )
        self.assertIn(f"MAIN_PUSH_NOT_FROM_MERGED_PR:{SHA}", failures)

    def test_mismatched_merge_sha_is_rejected(self):
        failures = MODULE.verify_main_push_provenance(
            "llhzx2018/core-free-runner-public",
            SHA,
            lambda repository, sha: [
                {
                    "merged_at": "2026-08-29T00:00:00Z",
                    "merge_commit_sha": "b" * 40,
                    "base": {"ref": "main"},
                }
            ],
        )
        self.assertIn(f"MAIN_PUSH_NOT_FROM_MERGED_PR:{SHA}", failures)

    def test_invalid_identity_is_rejected_before_network(self):
        self.assertTrue(
            MODULE.verify_main_push_provenance(
                "bad-repository", SHA, lambda repository, sha: []
            )[0].startswith("MAIN_PUSH_REPOSITORY_INVALID")
        )
        self.assertTrue(
            MODULE.verify_main_push_provenance(
                "llhzx2018/core-free-runner-public", "not-a-sha", lambda repository, sha: []
            )[0].startswith("MAIN_PUSH_SHA_INVALID")
        )


if __name__ == "__main__":
    unittest.main()
