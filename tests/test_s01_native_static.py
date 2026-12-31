import copy
from datetime import datetime, timezone
from pathlib import Path
import sys
import subprocess
import unittest
from unittest.mock import patch
import tempfile
from types import SimpleNamespace


import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from s01_native_static import S01, OWNER, OID, APP101_FLOW, identity, authorize
from native_control_review import static_adoption, APP102_REPO
import shared_test_lock as lock


class NativeStaticTests(unittest.TestCase):
    def test_owner_and_exact_revision(self):
        stamp = "2026-12-26T10:00:00+00:00"
        now = datetime.fromisoformat(stamp)
        head, tree, base = "a"*40, "b"*40, "c"*40
        for name, (rid, component, _, _) in S01.items():
            full = OWNER+"/"+name
            user = {"id": OID}
            repo = dict(id=rid, name=name, full_name=full, private=True, default_branch="main")
            body = f"VFTEST-NATIVE-HEAVY-V1 SOURCE={head} TREE={tree} TEST=s01-static-source"
            comment = dict(created_at=stamp, updated_at=stamp, user=user, author_association="OWNER", body=body)
            event = dict(repository=repo, action="created", sender=user, issue=dict(number=55, pull_request={"url":"test"}), comment=comment)
            env = dict(GITHUB_REPOSITORY=full, GITHUB_REPOSITORY_ID=str(rid), GITHUB_EVENT_NAME="issue_comment",
                       GITHUB_REF="refs/heads/main", GITHUB_RUN_ATTEMPT="1", GITHUB_ACTOR_ID=str(OID),
                       GITHUB_WORKFLOW_REF=full+"/"+APP101_FLOW+"@refs/heads/main",
                       GITHUB_ACTOR=OWNER, GITHUB_TRIGGERING_ACTOR=OWNER, RUNNER_NAME="VF-"+component+"-HyperV")
            self.assertEqual(identity(event, env, now), (component, full, rid, 55, head, tree))
            for key in env:
                with self.assertRaises(ValueError):
                    identity(event, dict(env, **{key:"other"}), now)
            for change in ({"user":{"id":0}}, {"updated_at":"changed"}, {"body":body+" extra"},
                           {"body":body.replace(tree,"main")}, {"author_association":"MEMBER"}):
                with self.assertRaises(ValueError):
                    identity(dict(event, comment=dict(comment, **change)), env, now)
            with self.assertRaises(ValueError):
                identity(event, env, datetime(2026,12,26,11,1,tzinfo=timezone.utc))
            pr = dict(head=dict(repo=repo, sha=head), base=dict(repo=repo, sha=base, ref="main"),
                      user=user, state="open", draft=False)
            self.assertEqual(authorize(pr, full, rid, head, base), base)
            merged = dict(pr, state="closed", merged=True, merged_by=user, merge_commit_sha=base)
            self.assertEqual(authorize(merged, full, rid, head, base), base)
            for bad in (dict(pr, draft=True), dict(pr, state="closed", merged=False),
                        dict(merged, merge_commit_sha=head), dict(pr, user={"id":0}),
                        dict(pr, head=dict(repo=dict(repo, id=0), sha=head)),
                        dict(pr, head=dict(repo=repo, sha=base)), dict(pr, base=dict(pr["base"], sha=head))):
                with self.assertRaises(ValueError):
                    authorize(bad, full, rid, head, base)

    def test_exact_job_and_unchanged_existing_controls(self):
        pin = "d"*40
        folder = ROOT / ".github/actions/s01-static"
        action = yaml.safe_load((folder/"action.yml").read_text())["runs"]
        self.assertEqual(action["using"], "composite")
        self.assertEqual(sum("gov-read" in step.get("with",{}).get("token","") for step in action["steps"]), 1)
        self.assertTrue(all(step["with"]["persist-credentials"] is False for step in action["steps"] if "uses" in step))
        template = (folder/"job.yml").read_text()
        for name, (rid, component, _, _) in S01.items():
            old = {True: {"pull_request":None, "push":{}, "workflow_dispatch":None},
                   "jobs":{"static-source-contract":{"steps":[{"run":"test"}]}}}
            new = copy.deepcopy(old)
            if name == APP102_REPO:
                new[True]["issue_comment"] = {"types":["created"]}
                new["jobs"]["static-source-contract"]["if"] = "github.event_name != 'issue_comment'"
            job = yaml.safe_load(template.replace("RID",str(rid)).replace("REPO",name)
                                .replace("LABEL","vf-"+component.lower()).replace("PIN",pin))
            new["jobs"].update(job)
            static_adoption(old, new, name, pin)
            for field in ("if","runs-on","steps","permissions"):
                bad = copy.deepcopy(new)
                del bad["jobs"]["native-static"][field]
                with self.assertRaises(ValueError):
                    static_adoption(old, bad, name, pin)
            del new[True]["pull_request"]
            with self.assertRaises(ValueError):
                static_adoption(old, new, name, pin)


class SharedCapacityTests(unittest.TestCase):
    def test_finite_shared_slice_headroom_preserves_existing_admission(self):
        gib = 1024**3
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            aggregate = root / "vftest.slice"
            group = aggregate / "runner.service"
            group.mkdir(parents=True)
            meminfo = root / "meminfo"

            def budget(scope, limit, used):
                (scope / "memory.max").write_text(str(limit * gib))
                (scope / "memory.current").write_text(str(used * gib))

            # host, runner used, aggregate limit/used, cores, disk, expected
            cases = [
                (12, 1, 16, 6, 6, 12, True),
                (12, 1, 12, 3, 6, 12, False),
                (12, 3, 16, 4, 6, 12, False),
                (9, 1, 16, 3, 6, 12, False),
                (12, 1, 16, 3, 5, 12, False),
                (12, 1, 16, 3, 6, 11, False),
                (12, 1, 12, 2, 6, 12, True),
                (13, 1, 14, 4, 6, 12, True),
                (13, 1, 14, 5, 6, 12, False),
            ]
            for host, used, limit, total, cores, disk, allowed in cases:
                with self.subTest(host=host, used=used, limit=limit, total=total,
                                  cores=cores, disk=disk):
                    meminfo.write_text(f"MemAvailable: {host * gib // 1024} kB\n")
                    budget(group, 12, used)
                    budget(aggregate, limit, total)
                    with patch.object(lock, "Path", return_value=meminfo), \
                         patch.object(lock.os, "sched_getaffinity", return_value=set(range(cores))), \
                         patch.object(lock.shutil, "disk_usage", return_value=SimpleNamespace(free=disk*gib)), \
                         patch.dict(lock.os.environ, {"GITHUB_WORKSPACE": temporary}):
                        if allowed:
                            lock._capacity(group)
                        else:
                            with self.assertRaisesRegex(ValueError, "^RESOURCE_CAPACITY$"):
                                lock._capacity(group)
            with patch.object(lock, "Path", return_value=meminfo), \
                 patch.object(lock.os, "sched_getaffinity", return_value=set(range(6))), \
                 patch.object(lock.shutil, "disk_usage", return_value=SimpleNamespace(free=12*gib)), \
                 patch.dict(lock.os.environ, {"GITHUB_WORKSPACE": temporary}):
                (aggregate / "memory.max").write_text("max")
                with self.assertRaises(ValueError):
                    lock._capacity(group)
                (aggregate / "memory.max").unlink()
                with self.assertRaises(FileNotFoundError):
                    lock._capacity(group)
                wrong = root / "runner.service"
                with self.assertRaisesRegex(ValueError, "^CGROUP$"):
                    lock._capacity(wrong)

class AggregateGuardProfileTests(unittest.TestCase):
    def test_reviewed_profiles_and_physical_floor(self):
        script = ROOT / "scripts" / "vf_hyperv_resource_guard.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        source = script.read_text()
        # Execute the actual pure Bash predicate, never root/host operations.
        predicate = source.split("aggregate_profile_matches() {", 1)[1].split(
            "\naggregate_readback() {", 1)[0]
        cases = [
            (19922944, 15032385536, 17179869184, True),
            (16374276, 15032385536, 17179869184, False),
            (16374276, 13958643712, 15032385536, True),
            (16252928, 13958643712, 15032385536, True),
            (16252927, 13958643712, 15032385536, False),
            (16374276, 13958643712, 17179869184, False),
            (16374276, 15032385536, 15032385536, False),
            (16374276, 13958643712, "max", False),
            ("unknown", 13958643712, 15032385536, False),
        ]
        for total, high, maximum, allowed in cases:
            with self.subTest(total=total, high=high, maximum=maximum):
                result = subprocess.run(
                    ["bash", "-c", "aggregate_profile_matches() {" + predicate +
                     '\naggregate_profile_matches "$@"', "profile",
                     str(total), str(high), str(maximum)], capture_output=True)
                self.assertEqual(result.returncode == 0, allowed, result.stderr)
        self.assertIn('aggregate_profile_matches "$total_kib" "$high" "$max"', source)
