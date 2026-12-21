from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest

from scripts.check_pages_preflight import inspect_workflow, parse_request, validate_event


class PagesPreflightTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        self.control = "e" * 40
        self.body = ("VF-S03-PAGES-V1 TARGET=W01 ACTION=deploy VERSION=0.8.4 SOURCE=" + "a"*40 +
                     " TREE=" + "b"*40 + " RELEASE=123 ASSET=456 BYTES=789 SHA256=" + "c"*64 +
                     " PR=67 GOV=" + "d"*40 + " OWNING=" + "f"*40 + " CONTROL=" + self.control)
        self.user = {"login": "llhzx2018", "id": 211045687}
        self.event = {"sender": self.user, "action": "created",
                      "issue": {"number": 9, "state": "closed", "pull_request": {}},
                      "comment": {"id": 10, "user": self.user, "author_association": "OWNER",
                                  "body": self.body, "created_at": "2026-12-07T11:55:00Z",
                                  "updated_at": "2026-12-07T11:55:00Z"}}
        self.event["issue"]["pull_request"] = {"url": "fixture"}
        self.ctx = {"repository": "llhzx2018/system-runner-public", "repository_id": 1334918847,
                    "event_name": "issue_comment", "ref": "refs/heads/main", "run_attempt": 1,
                    "actor": "llhzx2018", "triggering_actor": "llhzx2018",
                    "sha": self.control, "live_main": self.control}

    def admit(self, event=None, ctx=None, live=None):
        return validate_event(event or self.event, ctx or self.ctx,
                              live if live is not None else copy.deepcopy(self.event["comment"]),
                              self.now, 9)

    def test_fixed_projects(self):
        self.assertEqual(self.admit()["pages_project"], "vf-app")
        with self.assertRaisesRegex(ValueError,"DEV01_PUBLIC_PAGES_RETIRED"):
            parse_request(self.body.replace("TARGET=W01", "TARGET=D01"))

    def test_arbitrary_targets_and_extra_fields_denied(self):
        for body in (self.body.replace("TARGET=W01", "TARGET=A01"), self.body + " PROJECT=other",
                     self.body + "\n", self.body.replace("ACTION=deploy", "ACTION=sync")):
            with self.subTest(body=body[:60]), self.assertRaises(ValueError):
                parse_request(body)

    def test_context_denials(self):
        for key, value in (("repository_id", 1), ("ref", "refs/heads/feature"),
                           ("event_name", "pull_request_target"), ("event_name", "workflow_call"),
                           ("event_name", "push"), ("run_attempt", 2), ("actor", "other"),
                           ("triggering_actor", "other"), ("live_main", "0"*40)):
            ctx = {**self.ctx, key: value}
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.admit(ctx=ctx)

    def test_owner_numeric_identity(self):
        event = copy.deepcopy(self.event)
        event["sender"]["id"] = 99
        with self.assertRaises(ValueError):
            self.admit(event=event)

    def test_wrong_pr(self):
        event = copy.deepcopy(self.event)
        event["issue"]["number"] = 8
        with self.assertRaises(ValueError):
            self.admit(event=event)

    def test_edited_or_replayed_comment(self):
        for field, value in (("body", self.body + " "), ("updated_at", "2026-12-07T11:56:00Z"), ("id", 11)):
            live = {**self.event["comment"], field: value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.admit(live=live)

    def test_expired_and_future_denied(self):
        for stamp in ("2026-12-07T10:59:59Z", "2026-12-07T12:00:01Z"):
            event = copy.deepcopy(self.event)
            event["comment"].update(created_at=stamp, updated_at=stamp)
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                self.admit(event=event, live=event["comment"])

    def scan(self, source):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "fixture.yml"
            path.write_text(source)
            return inspect_workflow(path)

    def test_ordinary_workflow_allowed(self):
        x = self.scan("on: [pull_request, push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
        self.assertEqual(x["failures"], [])

    def test_reserved_env_literal_and_quoted_denied(self):
        for text in ("environment: cloudflare-pages-production",
                     "'environment': {name: 'cloudflare-pages-production'}",
                     'environment: "CLOUDFLARE-PAGES-PRODUCTION"'):
            with self.subTest(text=text):
                self.assertTrue(self.scan("on: push\njobs:\n  test:\n    " + text + "\n")["failures"])

    def test_dynamic_environment_denied(self):
        self.assertTrue(self.scan("on: push\njobs:\n  test:\n    environment: \u0024{{ inputs.env }}\n")["failures"])

    def test_reserved_secret_denied(self):
        self.assertTrue(self.scan("on: push\njobs:\n  test:\n    env:\n      TOKEN: \u0024{{ secrets.CLOUDFLARE_API_TOKEN }}\n")["failures"])

    def test_ambiguous_yaml_denied(self):
        with self.assertRaises(ValueError):
            self.scan("on: push\njobs:\n  test:\n    environment: dev\n    environment: prod\n")


class IndependentReadbackTests(unittest.TestCase):
    def setUp(self):
        from scripts.pages_independent_readback import PREFIX
        self.body=(PREFIX+" RUN=123 ARTIFACT=456 ARCHIVE_SHA256="+"a"*64+
                   " DEPLOYMENT=12345678-abcd GOV="+"b"*40+" OWNING_BASE="+"c"*40+
                   " OWNING="+"d"*40+" OWNING_TREE="+"e"*40+" VERIFIER="+"f"*40+
                   " HELPER="+"1"*40+" HELPER_TREE="+"2"*40+" HELPER_PR=5107"+
                   " PROOF=789 CONTROL="+"3"*40)

    def test_exact_readback_request_and_no_arbitrary_command(self):
        from scripts.pages_independent_readback import parse
        q=parse(self.body)
        self.assertEqual(q["run"],"123")
        self.assertEqual(q["owning"],"d"*40)
        for bad in (self.body+" COMMAND=node",self.body+"\n",
                    self.body.replace("RUN=123","RUN=0"),self.body.replace("HELPER_PR=5107","HELPER_PR=-1"),
                    self.body.replace("DEPLOYMENT=12345678-abcd","DEPLOYMENT=https://other"),
                    self.body.replace("VERIFIER="+"f"*40,"VERIFIER=main"),
                    self.body.replace("ARCHIVE_SHA256="+"a"*64,"ARCHIVE_SHA256="+"a"*63)):
            with self.subTest(bad=bad[-50:]),self.assertRaisesRegex(ValueError,"READBACK_REQUEST"):
                parse(bad)

    def test_only_actual_successful_deploy_step_counts(self):
        from scripts.pages_independent_readback import successful_job
        step="Exact approved Direct Upload and canonical Provider readback"
        job={"id":123,"name":"deploy","conclusion":"success","steps":[{"name":step,"conclusion":"success"}]}
        self.assertEqual(successful_job([job],"deploy",step),job)
        for rows in ([],[job,job],[{**job,"conclusion":"failure"}],
                     [{**job,"steps":[]}],[{**job,"steps":[{"name":step,"conclusion":"skipped"}]}]):
            with self.assertRaisesRegex(ValueError,"READBACK_PRIOR_STEP"):
                successful_job(rows,"deploy",step)

    def test_historical_log_exact_job_step_and_single_marker(self):
        from unittest.mock import patch
        from scripts.pages_independent_readback import prior_log, verify_canonical_log
        from scripts.pages_contract import REPO
        deployment="12345678-abcd"
        # Observed CLI formatting and ordered public markers from the actual
        # historical deployment; synthetic deployment ID for negative fixtures.
        prefix=b"deploy\tUNKNOWN STEP\t"
        group=b"##[group]Run python3 -B -m scripts.pages_fixed_control deploy"
        endgroup=b"##[endgroup]"
        rehash=b"ACTUAL_HANDOFF_BYTES=PASS;FILES=157"
        write=b"PROVIDER_WRITE_ATTEMPTED=YES"
        marker=b"PROVIDER_CANONICAL_SOURCE=PASS;DEPLOYMENT="+deployment.encode()+b";NATIVE_HOSTS=8"
        cleanup=b"##[group]Run rm -rf -- stage"
        bodies=[group,endgroup,rehash,write,marker,cleanup]
        def fixture(items, label=prefix):
            return b"\n".join(label+b"2026-12-21T11:26:54."+str(i).encode()+b"Z "+v
                              for i,v in enumerate(items))+b"\n"
        raw=fixture(bodies)
        verify_canonical_log(raw,deployment)
        verify_canonical_log(fixture(bodies,b"deploy\tExact approved Direct Upload and canonical Provider readback\t"),deployment)
        with patch("scripts.pages_independent_readback.runtime.command",return_value=raw) as read:
            prior_log(123,{"id":456},deployment)
            self.assertEqual(read.call_args.args[1],["gh","run","view","123","--repo",REPO,
                "--attempt","1","--job","456","--log"])
            self.assertNotIn("GH_DEBUG",read.call_args.kwargs["env"])
        for invalid in (
                b"",fixture([group,endgroup,rehash,write,marker,marker,cleanup]),
                fixture(bodies,b"other\tUNKNOWN STEP\t"),fixture(bodies,b"deploy\tother step\t"),
                raw.replace(b"12345678-abcd",b"12345678-abce"),
                raw.replace(marker,marker+b" trailing"),raw.replace(marker,b"echo "+marker),
                raw.replace(b"NATIVE_HOSTS=8",b"NATIVE_HOSTS=0"),
                fixture([group,endgroup,rehash,write,cleanup,marker]),
                fixture([endgroup,rehash,write,marker,cleanup]),
                fixture([group,group,endgroup,rehash,write,marker,cleanup]),
                fixture([group,endgroup,write,rehash,marker,cleanup]),
                fixture([group,endgroup,rehash,marker,cleanup]),
                fixture([group,endgroup,rehash,write,marker]),
                fixture([group,endgroup,rehash,write,marker,cleanup,
                         marker.replace(b"12345678-abcd",b"12345678-abce")]),
                raw+b"other job "+marker+b"\n"):
            with patch("scripts.pages_independent_readback.runtime.command",return_value=invalid) as read:
                with self.assertRaisesRegex(ValueError,"READBACK_CANONICAL_PROOF"):
                    prior_log(123,{"id":456},deployment)
                read.assert_called_once()
        with patch("scripts.pages_independent_readback.runtime.command",side_effect=ValueError("READBACK_PRIOR_LOG_FAILED")) as read:
            with self.assertRaisesRegex(ValueError,"READBACK_PRIOR_LOG_FAILED"):
                prior_log(123,{"id":456},deployment)
            read.assert_called_once()

    def test_independent_job_neither_writer_nor_build(self):
        import yaml
        from scripts.check_pages_preflight import StrictLoader
        root=Path(__file__).resolve().parents[1]
        row=yaml.load((root/".github/workflows/pages-fixed-control.yml").read_text(),Loader=StrictLoader)
        job=row["jobs"]["independent-readback"]
        self.assertNotIn("environment",job)
        self.assertNotIn("needs",job)
        self.assertEqual(set(job["permissions"].values()),{"read"})
        self.assertIn("github.run_attempt == 1",job["if"])
        self.assertIn("VF-S03-PAGES-READBACK-V1 ",job["if"])
        self.assertNotIn("VF-S03-PAGES-READBACK-V1 ",row["jobs"]["router"]["if"])
        steps=job["steps"]
        self.assertEqual([x["run"] for x in steps if x.get("run","").startswith("python3")],
          ["python3 -B -m scripts.pages_independent_readback admit",
           "python3 -B -m scripts.pages_independent_readback private",
           "python3 -B -m scripts.pages_independent_readback browser"])
        browser=next(x for x in steps if x.get("run","").endswith("readback browser"))
        self.assertNotIn("env",browser)
        self.assertEqual(steps[-1]["if"],"always()")
        self.assertIn("INDEPENDENT_READBACK_CLEANUP=PASS",steps[-1]["run"])
        self.assertFalse(any("CLOUDFLARE_" in str(x) or "wrangler" in str(x) for x in steps))


if __name__ == "__main__":
    unittest.main()
