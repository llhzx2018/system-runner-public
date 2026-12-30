#!/usr/bin/env python3
"""Candidate GET-only Pages target adapter; no provider write capability."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from urllib.parse import urlsplit
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler

if __package__ in (None, ""):
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.pages_contract import WEB01_SITES

TARGETS = {"D01":"vf-ui","W01":"vf-app", **{k:v[1] for k,v in WEB01_SITES.items()}}
MAX_RESPONSE = 2 * 1024 * 1024


class Denied(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_project(target, account, token, opener=None):
    # Target never comes from a URL, arbitrary slug or account supplied in an approval.
    slug = TARGETS.get(target)
    if not slug or not re.fullmatch(r"[0-9a-fA-F]{32}", account or "") or not token:
        raise Denied("FIXED_PROJECT_OR_CREDENTIAL_MISSING")
    host = slug + ".pages.dev"
    url = f"https://api.cloudflare.com/client/v4/accounts/{account}/pages/projects/{slug}"
    request = Request(url, method="GET", headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
        "User-Agent": "VF-S03-Pages-readonly/1",
    })
    transport = opener if opener is not None else build_opener(NoRedirect())
    try:
        with transport.open(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url:
                raise Denied("PROVIDER_RESPONSE_DENIED")
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise Denied("PROVIDER_RESPONSE_TOO_LARGE")
        payload = json.loads(raw)
    except HTTPError as error:
        # Never include response body, URL, headers or underlying exception.
        raise Denied(f"PROVIDER_HTTP_{error.code}") from None
    except (URLError, TimeoutError, OSError, ValueError, TypeError):
        raise Denied("PROVIDER_READ_FAILED") from None
    p = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(p, dict) or payload.get("success") is not True:
        raise Denied("PROJECT_RESPONSE_SHAPE")
    # Cloudflare Get Project defines source as optional. An omitted field and
    # explicit JSON null represent no configured source; a non-null value is
    # never accepted. This matches the existing owning D01 validator.
    source_state = "ABSENT" if "source" not in p else ("NULL" if p["source"] is None else "NON_NULL")
    name_ok = p.get("name") == slug
    host_ok = p.get("subdomain") == host
    branch_ok = p.get("production_branch") == "main"
    # Only fixed enum/boolean evidence, never arbitrary returned values or body.
    print("PROJECT_IDENTITY_FIELDS:NAME=" + ("PASS" if name_ok else "DENIED") +
          ";NATIVE_HOST=" + ("PASS" if host_ok else "DENIED") +
          ";MAIN_BRANCH=" + ("PASS" if branch_ok else "DENIED") +
          ";SOURCE=" + source_state)
    if not (name_ok and host_ok and branch_ok and source_state in ("NULL", "ABSENT")):
        raise Denied("DIRECT_UPLOAD_TARGET_IDENTITY")
    if target in WEB01_SITES:
        project_identity(p)
    return p


def project_identity(project):
    value = project.get("id")
    if not isinstance(value,str) or not re.fullmatch(r"[a-zA-Z0-9-]{8,80}",value):
        raise Denied("PROVIDER_PROJECT_ID")
    return hashlib.sha256(value.encode()).hexdigest()


def deployment_inventory(target, account, token, expected_id=None, allow_empty=False, opener=None, reject_marker=None, expected_source=None):
    slug = TARGETS.get(target)
    if not slug or not re.fullmatch(r"[0-9a-fA-F]{32}", account or "") or not token:
        raise Denied("FIXED_PROJECT_OR_CREDENTIAL_MISSING")
    host = slug + ".pages.dev"
    base = f"https://api.cloudflare.com/client/v4/accounts/{account}/pages/projects/{slug}/deployments"
    transport = opener if opener is not None else build_opener(NoRedirect())
    seen, hosts = set(), set()
    expected_total = None

    def native_host(raw, alias=False):
        if not isinstance(raw, str):
            raise Denied("NATIVE_DEPLOYMENT_URL")
        if not alias and not raw.startswith("https://"):
            raise Denied("NATIVE_DEPLOYMENT_URL")
        u = urlsplit(raw if "://" in raw else "https://" + raw)
        if alias and u.hostname and not u.hostname.endswith(".pages.dev"):
            return
        if u.scheme != "https" or u.username or u.password or u.port or not u.hostname:
            raise Denied("NATIVE_DEPLOYMENT_URL")
        if alias and u.hostname == host:
            return
        if not u.hostname.endswith("." + host):
            raise Denied("NATIVE_DEPLOYMENT_HOST")
        hosts.add(u.hostname)

    for page in range(1, 101):
        url = base + ("" if page == 1 else "?page=" + str(page))
        request = Request(url, method="GET", headers={"Authorization": "Bearer " + token,
                          "Accept": "application/json", "User-Agent": "VF-S03-Pages-readonly/1"})
        try:
            with transport.open(request, timeout=20) as response:
                if response.status != 200 or response.geturl() != url:
                    raise Denied("DEPLOYMENT_LIST_RESPONSE")
                raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise Denied("DEPLOYMENT_LIST_TOO_LARGE")
            payload = json.loads(raw)
        except HTTPError as error:
            raise Denied("PROVIDER_HTTP_" + str(error.code)) from None
        except (URLError, TimeoutError, OSError, ValueError, TypeError):
            raise Denied("DEPLOYMENT_LIST_READ_FAILED") from None
        rows = payload.get("result")
        info = payload.get("result_info") or {}
        if payload.get("success") is not True or not isinstance(rows, list):
            raise Denied("DEPLOYMENT_LIST_SHAPE")
        if info.get("page") is not None and int(info["page"]) != page:
            raise Denied("DEPLOYMENT_LIST_PAGE")
        if info.get("total_count") is not None:
            total = int(info["total_count"])
            if total < 0 or (expected_total is not None and total != expected_total):
                raise Denied("DEPLOYMENT_LIST_DRIFT")
            expected_total = total
        for row in rows:
            if reject_marker is not None:
                meta = (row.get("deployment_trigger") or {}).get("metadata") or {}
                if meta.get("commit_message") == reject_marker:
                    raise Denied("PROVIDER_OWNER_REQUEST_ALREADY_CONSUMED")
            identity = row.get("id")
            if not isinstance(identity, str) or identity in seen:
                raise Denied("DEPLOYMENT_ID_DUPLICATE")
            seen.add(identity)
            if expected_source is not None and identity == expected_id:
                meta = (row.get("deployment_trigger") or {}).get("metadata") or {}
                if (row.get("environment") != "production" or row.get("is_skipped") is not False
                        or (row.get("latest_stage") or {}).get("status") != "success"
                        or (row.get("deployment_trigger") or {}).get("type") != "ad_hoc"
                        or meta.get("branch") != "main" or meta.get("commit_hash") != expected_source):
                    raise Denied("ROLLBACK_HISTORICAL_SOURCE")
            native_host(row.get("url"))
            for alias in row.get("aliases") or []:
                native_host(alias, alias=True)
        if expected_total is not None and len(seen) > expected_total:
            raise Denied("DEPLOYMENT_LIST_COUNT")
        if info.get("total_pages") is not None:
            last = page >= int(info["total_pages"])
        elif expected_total is not None:
            last = len(seen) == expected_total
        else:
            last = not info.get("per_page") or len(rows) < int(info["per_page"])
        if last:
            if (expected_total is not None and len(seen) != expected_total) or (not hosts and not allow_empty):
                raise Denied("DEPLOYMENT_LIST_INCOMPLETE")
            if expected_id is not None and expected_id not in seen:
                raise Denied("CANONICAL_NOT_IN_PROVIDER_LIST")
            return len(hosts)
        if not rows:
            raise Denied("DEPLOYMENT_LIST_INCOMPLETE")
    raise Denied("DEPLOYMENT_LIST_PAGE_BOUND")


def web01_manual_sync_receipt(project):
    """Fixed public identity receipt for the already executed WEB01 #25 sync.
    No request-supplied source, marker, target or provider mutation.
    Other canonical deployments remain valid for the ordinary generic probe.
    """
    source = "b89fadf812a97bd4b3f56a5d439d3e963a3ca95b"
    marker = "VF-S03-APP-MANUAL-52786162177"
    if project_identity(project) != "ac1b47017daf7f332b85f5cc256d39af09c9651d92fb8c73d132cb2bf3f36d17":
        return {"status": "NOT_MATCHED", "reason": "PROJECT_IDENTITY"}
    d = project.get("canonical_deployment")
    if not isinstance(d, dict):
        return {"status": "NOT_MATCHED", "reason": "CANONICAL_ABSENT"}
    trigger = d.get("deployment_trigger")
    stage = d.get("latest_stage")
    if (not isinstance(trigger, dict) or not isinstance(stage, dict)
            or d.get("environment") != "production" or stage.get("status") != "success"
            or d.get("is_skipped") is not False or trigger.get("type") != "ad_hoc"):
        return {"status": "NOT_MATCHED", "reason": "CANONICAL_STATUS"}
    meta = trigger.get("metadata")
    if not isinstance(meta, dict) or meta.get("branch") != "main" or meta.get("commit_hash") != source:
        return {"status": "NOT_MATCHED", "reason": "CANONICAL_SOURCE"}
    if meta.get("commit_message") != marker:
        return {"status": "NOT_MATCHED", "reason": "MANUAL_MARKER"}
    ident = d.get("id")
    if (not isinstance(ident, str)
            or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", ident)
            or ident == "8e53e9ab-4597-40b3-ae48-5014b44de5f5"):
        return {"status": "NOT_MATCHED", "reason": "DEPLOYMENT_ID"}
    return {"status": "MATCHED", "deployment_id": ident, "source": source, "marker": marker}


def project_read(target, account, token, opener=None, *, include_manual_identity=False):
    project = _read_project(target, account, token, opener)
    slug = TARGETS[target]
    result = {"target": target, "project": slug, "native_host": slug + ".pages.dev",
              "provider_read": "PASS", "provider_write": "NOT_TESTED"}
    if target in WEB01_SITES:
        result["project_sha256"] = project_identity(project)
    if target == "W01_APP" and include_manual_identity:
        result["web01_manual_sync_identity"] = web01_manual_sync_receipt(project)
    return result


def main():
    # Only the dedicated protected-main probe may inject provider credentials.
    try:
        account = os.environ.get("CLOUDFLARE_ACCOUNT_ID")
        token = os.environ.get("CLOUDFLARE_API_TOKEN")
        if len(sys.argv) != 2 or sys.argv[1] not in TARGETS:
            raise Denied("FIXED_PROJECT_REQUIRED")
        target = sys.argv[1]
        result = project_read(target, account, token, include_manual_identity=True)
        receipt = result.get("web01_manual_sync_identity", {})
        matched = receipt.get("status") == "MATCHED"
        result["native_deployment_hosts"] = deployment_inventory(
            target, account, token, allow_empty=not matched,
            expected_id=receipt["deployment_id"] if matched else None,
            expected_source=receipt["source"] if matched else None)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Denied as error:
        print("PAGES_READONLY_DENIED:" + str(error))
        return 1
    except Exception:
        print("PAGES_READONLY_DENIED:UNCLASSIFIED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
