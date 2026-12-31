"""Shared, read-only JUnit diagnostic normalization for existing VF test lanes.

No dispatch, shell, credentials, workspace mutation, or raw log publication.
Use only after the owning lane has admitted its exact source and test ID.
"""
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET

MAX_REPORT = 4 * 1024 * 1024
MAX_CASES = 20000
MAX_FAILURES = 40
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_\\.:/() -]{0,179}\Z")
REASONS = (
    ("ASSERT_EQUALITY", ("failed asserting that", "to equal", "to be equal", "assertionerror")),
    ("ASSERT_HTTP_STATUS", ("expected response status", "unexpected status code")),
    ("ASSERT_VISIBILITY", ("tobevisible", "to be visible")),
    ("ASSERT_TIMEOUT", ("timeouterror", "timeout exceeded", "timed out")),
    ("DB_CONNECTION", ("sqlstate[hy000] [2002]", "connection refused")),
    ("DEPENDENCY_MISSING", ("module not found", "class not found", "cannot find module")),
    ("PERMISSION_DENIED", ("permission denied",)),
    ("ASSERT_CONTAINS", ("tocontain", "to contain", "not to contain")),
    ("ASSERT_LENGTH", ("tohavelength", "to have length")),
    ("ASSERT_MISMATCH", ("expected", "actual")),
)

def _reason(value: str, tag: str) -> str:
    low = value[:65536].lower()
    # More specific diagnostics precede the generic assertion category.
    for reason, needles in REASONS[1:] + REASONS[:1]:
        if any(needle in low for needle in needles):
            return reason
    return "ASSERTION_FAILURE" if tag == "failure" else "TEST_RUNTIME_ERROR"

def _name(value: str, known_names: frozenset[str]) -> str:
    # Only names independently supplied from reviewed source may leave the
    # report. Parameterized titles and arbitrary XML strings remain private.
    candidates = [value, value.rsplit(" > ", 1)[-1]]
    parameterized = re.match(r"^([A-Za-z_][A-Za-z0-9_]*) with data set(?: |$)", value)
    if parameterized:
        candidates.append(parameterized.group(1))
    for candidate in candidates:
        if candidate in known_names and IDENTIFIER.fullmatch(candidate):
            return candidate
    return "case-" + hashlib.sha256(value.encode()).hexdigest()[:16]

def summarize_junit(data: bytes, *, known_names: frozenset[str] = frozenset()) -> dict:
    if not isinstance(data, bytes) or len(data) > MAX_REPORT:
        return {"status": "REPORT_INVALID", "reason": "REPORT_SIZE_OR_TYPE"}
    # Standard reporters use CDATA for failures; reject DTD/entity declarations
    # while permitting ordinary JUnit CDATA and XML comments.
    try:
        xml = data.decode("utf-8-sig")
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml, re.IGNORECASE):
            raise ValueError("declaration")
        root = ET.fromstring(xml)
    except (UnicodeError, ValueError, ET.ParseError):
        return {"status": "REPORT_INVALID", "reason": "REPORT_XML"}
    if root.tag not in {"testsuites", "testsuite"}:
        return {"status": "REPORT_INVALID", "reason": "REPORT_ROOT"}
    failures = []
    cases = failed = skipped = 0
    for case in root.iter("testcase"):
        cases += 1
        if cases > MAX_CASES:
            return {"status": "REPORT_INVALID", "reason": "REPORT_CASE_LIMIT"}
        problem = next((x for x in case if x.tag in {"failure", "error"}), None)
        if problem is None:
            skipped += int(case.find("skipped") is not None)
            continue
        failed += 1
        if len(failures) >= MAX_FAILURES:
            continue
        name = case.get("name", "")
        qualified = case.get("classname", "") + "::" + name
        identity = qualified if qualified in known_names else name
        details = problem.get("message", "")[:32768] + (problem.text or "")[:32768]
        failures.append({"test": _name(identity, known_names),
                         "kind": problem.tag,
                         "assertion": _reason(details, problem.tag)})
    return {"status": "REPORT_OBSERVED" if cases else "REPORT_EMPTY",
            "cases": cases, "failed": failed, "skipped": skipped,
            "failures": failures, "omitted_failures": failed - len(failures)}


# Existing Actions log/step-summary projection. Receipts describe only observed
# phases; no receipt is an authorization or a replacement for machine evidence.
def phase_receipt(*, lane, phase, outcome, reason, run, control, identity=None):
    if (lane not in {"reviewed-upgrade", "shared-publisher", "shared-test"}
            or not isinstance(phase,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}",phase)
            or outcome not in {"PASS","FAIL"}
            or not isinstance(reason,str) or not re.fullmatch(r"[A-Z0-9_]{1,100}",reason)
            or not isinstance(run,str) or not re.fullmatch(r"[1-9][0-9]{0,19}",run)
            or not isinstance(control,str) or not re.fullmatch(r"[a-f0-9]{40}",control)):
        raise ValueError("RECEIPT_FIELDS")
    if (outcome=="PASS") != (reason=="COMPLETED"):
        raise ValueError("RECEIPT_OUTCOME")
    keys={"source","tree","integrated_source","integrated_tree","channel_source",
          "channel_tree","hold","hold_tree","predecessor_source","predecessor_tree",
          "diagnostic_source","diagnostic_tree"}
    identity={} if identity is None else identity
    if not isinstance(identity,dict) or any(k not in keys or not isinstance(v,str)
            or not re.fullmatch(r"[a-f0-9]{40}",v) for k,v in identity.items()):
        raise ValueError("RECEIPT_IDENTITY")
    return {"lane":lane,"phase":phase,"outcome":outcome,"reason":reason,
            "run":run,"control":control,"identity":dict(sorted(identity.items()))}

def emit_phase_receipt(lane, phase, outcome, reason, identity=None):
    import os
    row=phase_receipt(lane=lane,phase=phase,outcome=outcome,reason=reason,
                      run=os.environ["GITHUB_RUN_ID"],control=os.environ["GITHUB_SHA"],
                      identity=identity)
    _write_receipt(row)


def _write_receipt(row):
    import json, os
    raw=json.dumps(row,sort_keys=True,separators=(",",":"))
    print("VF_PHASE_RECEIPT="+raw,flush=True)
    summary=os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary,"a",encoding="utf-8") as out:
                out.write("### Observed execution phase\n\n"+chr(96)*3+"json\n"+raw+"\n"+chr(96)*3+"\n")
        except OSError:
            # Log receipt is retained by Actions even if summary writing fails.
            print("VF_PHASE_SUMMARY_UNAVAILABLE",flush=True)


# Operational advice only. No exception text, command or private input in the receipt.
_REVIEW_ACTIONS = {
    "ADMISSION_DENIED": "CHECK_REQUEST_AND_OWNER",
    "INVALID_INVOCATION": "CHECK_CONTROL_ENTRY",
    "IDENTITY_NOT_VERIFIED": "CHECK_PR_SOURCE_AND_TREE",
    "SOURCE_CHECK_FAILED": "INSPECT_FAILED_CHECK_PRIVATELY",
    "CONTROL_WORKFLOW_SURFACE": "COMPARE_WORKFLOW_REVISIONS_PRIVATELY",
    "PYTHON_SYNTAX_ERROR": "INSPECT_PYTHON_SYNTAX_PRIVATELY",
    "EXPECTED_PROOF_MISSING": "CHECK_REQUIRED_EVIDENCE",
    "CHECK_TIMEOUT": "CHECK_TIMEOUT_AND_CLEANUP",
    "LOCAL_STORAGE_FULL": "CHECK_RUNNER_STORAGE",
    "LOCAL_ACCESS_DENIED": "CHECK_LOCAL_ACCESS",
    "DEPENDENCY_MISSING": "CHECK_RUNNER_DEPENDENCIES",
    "NETWORK_HINT": "CHECK_CONNECTIVITY",
    "ACCESS_HINT": "CHECK_ACCESS_EVIDENCE",
    "DEPENDENCY_HINT": "CHECK_RUNNER_DEPENDENCIES",
    "OUTPUT_LIMIT": "REVIEW_OUTPUT_LIMIT_PRIVATELY",
    "CHECK_CLEANUP": "CHECK_PROCESS_CLEANUP",
    "API_TRANSPORT": "CHECK_CONNECTIVITY",
    "API_HTTP_401": "CHECK_AUTHENTICATION",
    "API_HTTP_403_UNCLASSIFIED": "REVIEW_AUTHORIZED_RESPONSE_NO_REPLAY",
    "API_HTTP_404": "CHECK_ENDPOINT_AND_VISIBILITY",
    "API_HTTP_429": "CHECK_RATE_LIMIT",
    "API_HTTP_5XX": "CHECK_SERVICE_STATUS",
    "REVIEW_UNCLASSIFIED": "INSPECT_FAILED_PHASE_PRIVATELY",
}


def emit_review_failure(phase, reason, step=None):
    import os
    if phase not in {"admission", "invocation", "verification", "review"}:
        raise ValueError("REVIEW_PHASE")
    if reason not in _REVIEW_ACTIONS:
        reason = "REVIEW_UNCLASSIFIED"
    print("VFTEST_FAILURE_PHASE=" + phase + " REASON=" + reason, flush=True)
    row = phase_receipt(lane="shared-test", phase=phase, outcome="FAIL", reason=reason,
                        run=os.environ["GITHUB_RUN_ID"], control=os.environ["GITHUB_SHA"])
    row["next_action"] = _REVIEW_ACTIONS[reason]
    if step is not None:
        if phase != "review" or type(step) is not int or step < 1:
            raise ValueError("REVIEW_STEP")
        row["failed_step"] = step
    _write_receipt(row)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # The Checks UI and API can expose this without downloading job logs.
        where = "" if step is None else f" failed_step={step}"
        print(f"::error title=VF shared-test::phase={phase}{where} "
              f"reason={reason} next_action={row['next_action']}", flush=True)
