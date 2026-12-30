from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_estate_anti_drift.py"
SPEC = importlib.util.spec_from_file_location("check_estate_anti_drift", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _registry() -> dict:
    return {
        "schema": "vf.git-repository-registry.v1",
        "repositories": [
            {"repository": "llhzx2018/vf-start", "source_class": "VF_OWNED", "lifecycle": "ACTIVE", "route_status": "CURRENT_ROUTE"},
            {"repository": "llhzx2018/vf-forge", "source_class": "VF_OWNED", "lifecycle": "HISTORICAL", "route_status": "NON_AUTHORITY"},
            {"repository": "llhzx2018/core-agent", "source_class": "VF_OWNED", "lifecycle": "ACTIVE", "route_status": "CURRENT_ROUTE"},
            {"repository": "llhzx2018/system-updates", "source_class": "VF_OWNED", "lifecycle": "ACTIVE", "route_status": "CURRENT_ROUTE"},
            {"repository": "llhzx2018/core-free-runner-public", "source_class": "VF_OWNED", "lifecycle": "ACTIVE", "route_status": "CURRENT_ROUTE"},
            {"repository": "llhzx2018/core-free-runner-private", "source_class": "VF_OWNED", "lifecycle": "ACTIVE", "route_status": "CURRENT_ROUTE"},
            {"repository": "llhzx2018/gov-doc", "source_class": "VF_OWNED", "lifecycle": "ACTIVE", "route_status": "CURRENT_ROUTE"},
            {"repository": "llhzx2018/NotionNext", "source_class": "EXTERNAL_FORK", "lifecycle": "REFERENCE", "route_status": "NON_AUTHORITY", "upstream": "notionnext-org/NotionNext"},
            {"repository": "llhzx2018/core-test-runner", "source_class": "VF_OWNED", "lifecycle": "DELETED", "route_status": "TOMBSTONE"},
        ],
    }


def _authority() -> dict:
    return {
        "schema": "vf-agent-infra-authority/2",
        "status": "CURRENT",
        "public_runner": "llhzx2018/core-free-runner-public",
        "private_runner": "llhzx2018/core-free-runner-private",
        "hard_rules": {"allow_third_runner": False, "allow_third_credential": False},
        "legacy_runner_tombstone": {
            "canonical_id": "llhzx2018/core-test-runner",
            "state": "DELETED",
            "current_route": False,
            "compatibility_policy": "TOMBSTONE_AND_MIGRATION_EVIDENCE_ONLY",
        },
    }


class EstateAntiDriftTests(unittest.TestCase):
    def test_current_repository_workflows_are_read_only(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(MODULE.verify_local_workflows(root), [])

    def test_agent_canonical_old_and_new_names_and_private_identity(self):
        for name in ("core-agent", "system-agent"):
            value = _registry()
            row = next(r for r in value["repositories"] if r["repository"] == "llhzx2018/core-agent")
            row["repository"] = "llhzx2018/" + name
            current = "## 7. Infrastructure Router\nAGENT = llhzx2018/" + name + "\n## 8. Other"
            actual = MODULE.agent_repository(current, value)
            self.assertEqual(actual, row["repository"])
            self.assertEqual(MODULE.verify_registry(value), [])
            repo = {"full_name": actual, "id": 1336580357, "private": True, "default_branch": "main"}
            MODULE.verify_agent_identity(actual, repo)
            for patch in ({"id": 1}, {"private": False}, {"full_name": "llhzx2018/other"}, {"default_branch": "develop"}):
                with self.assertRaises(ValueError):
                    MODULE.verify_agent_identity(actual, {**repo, **patch})
            with self.assertRaises(ValueError):
                MODULE.agent_repository(current.replace(name, "other"), value)
            with self.assertRaises(ValueError):
                MODULE.agent_repository(current.replace(name, "system-agent" if name == "core-agent" else "core-agent"), value)
            value["repositories"].append({**row, "repository": "llhzx2018/" + ("system-agent" if name == "core-agent" else "core-agent")})
            self.assertIn("AGENT_CANONICAL_ROUTE", MODULE.verify_registry(value))
            with self.assertRaises(ValueError):
                MODULE.agent_repository(current, value)

    def test_private_runner_canonical_old_and_new_routes_and_identity(self):
        for name in ("core-free-runner-private", "system-runner-private"):
            with self.subTest(name=name):
                registry, authority = _registry(), _authority()
                row = next(r for r in registry["repositories"] if r["repository"] == "llhzx2018/core-free-runner-private")
                row["repository"] = authority["private_runner"] = "llhzx2018/" + name
                current = "## 7. Infrastructure Router\nPRIVATE = llhzx2018/" + name + "\n## 8. Other"
                actual = MODULE.private_runner_repository(current, registry, authority)
                self.assertEqual(actual, row["repository"])
                self.assertEqual(MODULE.verify_registry(registry), [])
                self.assertEqual(MODULE.verify_infra_authority(authority), [])
                metadata = {"full_name": actual, "id": 1334919371, "private": True, "default_branch": "main"}
                MODULE.verify_private_runner_identity(actual, metadata)
                for patch in ({"id": 1}, {"private": False}, {"full_name": "llhzx2018/unrelated"}, {"default_branch": "dev"}):
                    with self.assertRaises(ValueError):
                        MODULE.verify_private_runner_identity(actual, {**metadata, **patch})
                other = "system-runner-private" if name == "core-free-runner-private" else "core-free-runner-private"
                with self.assertRaises(ValueError):
                    MODULE.private_runner_repository(current.replace(name, other), registry, authority)
                with self.assertRaises(ValueError):
                    MODULE.private_runner_repository(current, registry, {**authority, "private_runner": "llhzx2018/" + other})
                with self.assertRaises(ValueError):
                    MODULE.private_runner_repository(current.replace(name, "unapproved"), registry, authority)
                registry["repositories"].append({**row, "repository": "llhzx2018/" + other})
                self.assertIn("PRIVATE_RUNNER_CANONICAL_ROUTE", MODULE.verify_registry(registry))
                with self.assertRaises(ValueError):
                    MODULE.private_runner_repository(current, registry, authority)

    def test_public_runner_same_id_and_consistent_current_route(self):
        for name in ("core-free-runner-public", "system-runner-public"):
            registry, authority = _registry(), _authority()
            row = next(r for r in registry["repositories"] if r["repository"] == "llhzx2018/core-free-runner-public")
            row["repository"] = authority["public_runner"] = "llhzx2018/" + name
            current = "## 7. Infrastructure Router\nPUBLIC = llhzx2018/" + name + "\n## 8. Other"
            actual = MODULE.public_runner_repository(current, registry, authority)
            self.assertEqual(actual, row["repository"])
            self.assertEqual(MODULE.verify_registry(registry), [])
            self.assertEqual(MODULE.verify_infra_authority(authority), [])
            meta = {"id":1334918847,"full_name":actual,"private":False,"default_branch":"main"}
            MODULE.verify_public_runner_identity(actual, meta)
            for patch in ({"id":1},{"private":True},{"full_name":"llhzx2018/other"},{"default_branch":"dev"}):
                with self.assertRaises(ValueError):
                    MODULE.verify_public_runner_identity(actual,{**meta,**patch})
            other = "system-runner-public" if name == "core-free-runner-public" else "core-free-runner-public"
            with self.assertRaises(ValueError):
                MODULE.public_runner_repository(current.replace(name,other),registry,authority)
            with self.assertRaises(ValueError):
                MODULE.public_runner_repository(current,registry,{**authority,"public_runner":"llhzx2018/"+other})
            registry["repositories"].append({**row,"repository":"llhzx2018/"+other})
            self.assertIn("PUBLIC_RUNNER_CANONICAL_ROUTE", MODULE.verify_registry(registry))
            with self.assertRaises(ValueError):
                MODULE.public_runner_repository(current,registry,authority)

    def test_update_current_route_and_immutable_repository_id(self):
        registry = _registry()
        current = "## 7. Infrastructure Router\nUPDATE = llhzx2018/system-updates\n## 8. Other"
        meta = {"full_name": "llhzx2018/system-updates", "id": 1334867234,
                "private": True, "default_branch": "main"}
        MODULE.verify_update_identity(current, registry, meta)
        for patch in ({"id": 1}, {"full_name": "llhzx2018/core-updates"},
                      {"private": False}, {"default_branch": "develop"}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                MODULE.verify_update_identity(current, registry, {**meta, **patch})
        with self.assertRaises(ValueError):
            MODULE.verify_update_identity(current.replace("system-updates", "core-updates"), registry, meta)
        row = next(r for r in registry["repositories"] if r["repository"] == "llhzx2018/system-updates")
        registry["repositories"].append({**row, "repository": "llhzx2018/core-updates"})
        with self.assertRaises(ValueError):
            MODULE.verify_update_identity(current, registry, meta)

    def test_current_authority_invariants_pass(self):
        self.assertEqual(MODULE.verify_registry(_registry()), [])
        self.assertEqual(MODULE.verify_infra_authority(_authority()), [])

    def test_deleted_runner_cannot_reactivate(self):
        value = _registry()
        legacy = next(item for item in value["repositories"] if item["repository"] == "llhzx2018/core-test-runner")
        legacy["lifecycle"] = "ACTIVE"
        legacy["route_status"] = "CURRENT_ROUTE"
        failures = MODULE.verify_registry(value)
        self.assertIn("LEGACY_RUNNER_REACTIVATED", failures)

    def test_p03_cannot_silently_return_to_current_route(self):
        value = _registry()
        p03 = next(item for item in value["repositories"] if item["repository"] == "llhzx2018/vf-forge")
        p03["lifecycle"] = "ACTIVE"
        p03["route_status"] = "CURRENT_ROUTE"
        failures = MODULE.verify_registry(value)
        self.assertIn("P03_ROUTE_NOT_RETIRED", failures)

    def test_external_fork_cannot_become_authority(self):
        value = _registry()
        fork = next(item for item in value["repositories"] if item["repository"] == "llhzx2018/NotionNext")
        fork["lifecycle"] = "ACTIVE"
        fork["route_status"] = "CURRENT_ROUTE"
        failures = MODULE.verify_registry(value)
        self.assertTrue(any(item.startswith("EXTERNAL_FORK_ROUTE") for item in failures))

    def test_dynamic_observation_cannot_enter_registry(self):
        value = _registry()
        value["repositories"][0]["main_sha"] = "0" * 40
        failures = MODULE.verify_registry(value)
        self.assertTrue(any(item.startswith("REGISTRY_DYNAMIC_FIELD") for item in failures))

    def test_legacy_runner_active_key_is_rejected(self):
        value = _authority()
        value["legacy_runner"] = "llhzx2018/core-test-runner"
        self.assertIn("LEGACY_RUNNER_ACTIVE_KEY_PRESENT", MODULE.verify_infra_authority(value))

    def test_write_capable_current_workflow_is_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "runner-selftest-current.yml").write_text(
                "name: bad\npermissions:\n  contents: write\nsteps:\n  - run: git push origin HEAD:main\n",
                encoding="utf-8",
            )
            (workflows / "core-agent-current-verify.yml").write_text(
                "permissions:\n  contents: read\nref: main\nrun: git -C source rev-parse HEAD\n",
                encoding="utf-8",
            )
            failures = MODULE.verify_local_workflows(root)
        self.assertTrue(any(item.startswith("CURRENT_WORKFLOW_CONTENTS_WRITE") for item in failures))
        self.assertTrue(any(item.startswith("CURRENT_WORKFLOW_DIRECT_GIT_PUSH") for item in failures))

    def test_hardcoded_core_agent_sha_is_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "core-agent-current-verify.yml").write_text(
                "permissions:\n  contents: read\nenv:\n  CORE_AGENT_SOURCE_SHA: " + "a" * 40 + "\nref: main\nrun: git -C source rev-parse HEAD\n",
                encoding="utf-8",
            )
            failures = MODULE.verify_local_workflows(root)
        self.assertIn("CORE_AGENT_CURRENT_HARDCODED_SHA", failures)


if __name__ == "__main__":
    unittest.main()
