#!/usr/bin/env python3
"""S03 Pages PRE-ADOPTION safety gate. No provider calls, no credentials."""
from __future__ import annotations

import argparse
import hashlib
import sys
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml

RESERVED = ("cloudflare-pages-production", "cloudflare_account_id", "cloudflare_api_token")
# Exact reviewed dedicated workflow Git blobs. Candidate lint is not independent
# merge review; protected Environment Owner review remains the independent barrier.
DEDICATED = {"pages-owner-deploy.yml": "3bb64f2c0459f14e574d526dea5f032d1ee7167d",
             "pages-readonly-probe.yml": "efb2da752604b9cadb329ff35e2d45af035362f0",
             "pages-fixed-control.yml": "61b1fc6bee59f038bf626e65afe48dbf18eb5774"}
# Support direct execution by existing CI as well as module imports.
if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.pages_contract import (REPO, REPO_ID, OWNER, OWNER_ID, TARGETS, require, owner, parse_request, validate_event)


class StrictLoader(yaml.BaseLoader):
    """Reject ambiguous mappings instead of silently accepting last-key wins."""


def mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result or key == "<<":
            raise ValueError("AMBIGUOUS_YAML_MAPPING")
        result[key] = loader.construct_object(value_node)
    return result


StrictLoader.add_constructor("tag:yaml.org,2002:map", mapping)



def inspect_workflow(path):
    payload = path.read_bytes()
    raw = payload.decode("utf-8")
    exact = path.name in DEDICATED and hashlib.sha1(b"blob " + str(len(payload)).encode() + b"\0" + payload).hexdigest() == DEDICATED[path.name]
    data = yaml.load(raw, Loader=StrictLoader)
    require(isinstance(data, dict), "WORKFLOW_MAPPING")
    # Pre-adoption is deliberately LOCKED: no actual workflow can reference
    # the environment or either production credential, even by quoted names.
    failures = ["RESERVED_PAGES_REFERENCE"] if not exact and any(x in raw.casefold() for x in RESERVED) else []
    if path.name in DEDICATED and not exact:
        failures.append("DEDICATED_WORKFLOW_BLOB_DRIFT")
    on = data.get("on", {})
    if isinstance(on, str):
        triggers = [on]
    elif isinstance(on, (dict, list)):
        triggers = list(on)
    else:
        raise ValueError("TRIGGER_SHAPE")
    jobs = data.get("jobs", {})
    require(isinstance(jobs, dict), "JOBS_MAPPING")
    for job in jobs.values():
        require(isinstance(job, dict), "JOB_MAPPING")
        if "environment" not in job:
            continue
        env = job["environment"]
        name = env.get("name") if isinstance(env, dict) else env
        # A computed name can select the reserved environment without its literal name.
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_. /-]+", name):
            failures.append("DYNAMIC_OR_UNKNOWN_ENVIRONMENT")
        elif name.casefold() == RESERVED[0] and not exact:
            failures.append("RESERVED_PAGES_ENVIRONMENT")
    write_surface = bool(re.search(
        r"(?i)(?:\bcontents\s*:\s*write|\bactions\s*:\s*write|\bwrite-all\b|"
        r"\bgit\s+push\b|VF_RELEASE_WRITE_TOKEN|gh\s+api\b[^\n]*(?:PATCH|PUT|POST))", raw))
    return {"triggers": sorted(triggers), "write_surface_hint": write_surface,
            "failures": sorted(set(failures))}


def audit(root):
    folder = root / ".github/workflows"
    paths = sorted((*folder.glob("*.yml"), *folder.glob("*.yaml")))
    require(paths, "NO_WORKFLOWS")
    records = {}
    for path in paths:
        try:
            records[path.name] = inspect_workflow(path)
        except (OSError, UnicodeError, ValueError, yaml.YAMLError, TypeError):
            # Do not echo YAML, event payloads, exceptions or potential secrets.
            records[path.name] = {"triggers": [], "write_surface_hint": False,
                                  "failures": ["WORKFLOW_PARSE_DENIED"]}
    for name in DEDICATED:
        if name not in records:
            records[name] = {"triggers": [], "write_surface_hint": False, "failures": ["DEDICATED_WORKFLOW_MISSING"]}
    return {
        "phase": "EXACT_DEDICATED_CANDIDATE",
        "workflow_count": len(paths),
        "trigger_counts": {event: sum(event in x["triggers"] for x in records.values())
                           for event in ("push", "pull_request", "pull_request_target",
                                         "workflow_run", "workflow_call", "issue_comment",
                                         "workflow_dispatch", "schedule", "repository_dispatch")},
        "main_write_surface_review_hints": [name for name, x in records.items() if x["write_surface_hint"]],
        "failures": {name: x["failures"] for name, x in records.items() if x["failures"]},
        "platform_protection": "NOT_PROVEN_BY_STATIC_GATE",
        "provider_permission": "NOT_PROVEN_NO_PROVIDER_CALL",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    result = audit(parser.parse_args().root)
    print(json.dumps(result, sort_keys=True))
    return int(bool(result["failures"]))


if __name__ == "__main__":
    raise SystemExit(main())
