#!/usr/bin/env python3
"""Read-only live HTTP authorization matrix for the isolated GP-neuro test project.

Required environment:
  SUPABASE_URL
  SUPABASE_PUBLISHABLE_KEY
  JWT_VIEWER
  JWT_ADMIN
  JWT_OWNER

Tokens are never printed. This script performs read-only requests only.
"""
import json
import os
import sys
import re
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 15
PROTECTED_TABLES = ("nodes", "commands", "agent_messages")
EXPECTED_TEST_HOST = "qwommrrrgtxfkduzhwde.supabase.co"


class CheckFailure(Exception):
    pass


def env_required(name):
    value = os.environ.get(name, "").strip()
    if not value:
        raise CheckFailure("missing environment variable: " + name)
    return value


def request(base, key, token, method, path, payload=None):
    url = base.rstrip("/") + path
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {
        "apikey": key,
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            raw = response.read(1024 * 1024).decode("utf-8", "replace")
            status = response.status
    except urllib.error.HTTPError as exc:
        raw = exc.read(4096).decode("utf-8", "replace")
        status = exc.code
    except urllib.error.URLError as exc:
        raise CheckFailure("network error: " + type(exc.reason).__name__)
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = None
    return status, parsed


def is_authorization_denial(result):
    """Only HTTP auth/permission denials count; 404 may mean a missing API object."""
    status, _payload = result
    return status in (401, 403)


def is_valid_supabase_url(value):
    try:
        parts = urllib.parse.urlsplit(value)
        return (
            parts.scheme == "https"
            and parts.hostname == EXPECTED_TEST_HOST
            and parts.port is None
            and parts.username is None
            and parts.password is None
            and parts.path in ("", "/")
            and not parts.query
            and not parts.fragment
        )
    except ValueError:
        return False


def expect_ok(label, result):
    status, _ = result
    if not 200 <= status < 300:
        raise CheckFailure("%s expected 2xx, got HTTP %d" % (label, status))
    print("PASS", label)


def expect_denied(label, result):
    status, payload = result
    if not is_authorization_denial(result):
        code = payload.get("code") if isinstance(payload, dict) else None
        shape = type(payload).__name__
        detail = ""
        if isinstance(payload, list):
            detail = " rows=%d" % len(payload)
            if payload and isinstance(payload[0], dict):
                detail += " columns=%s" % ",".join(sorted(payload[0].keys()))
        elif isinstance(payload, dict):
            detail = " response_keys=%s" % ",".join(sorted(payload.keys()))
        raise CheckFailure(
            "%s expected HTTP 401/403 authorization denial, got HTTP %d (code=%r, body_type=%s%s); "
            "response values are intentionally omitted. 404/400 are not accepted because they can hide missing tables/RPCs"
            % (label, status, code, shape, detail)
        )
    print("PASS", label, "(HTTP %d)" % status)


def role_from(payload):
    if isinstance(payload, list):
        payload = payload[0] if payload else None
    if not isinstance(payload, dict):
        return None
    return payload.get("role")


def main():
    base = env_required("SUPABASE_URL")
    key = env_required("SUPABASE_PUBLISHABLE_KEY")
    actors = {
        "viewer": env_required("JWT_VIEWER"),
        "admin": env_required("JWT_ADMIN"),
        "owner": env_required("JWT_OWNER"),
    }
    if not is_valid_supabase_url(base):
        raise CheckFailure("SUPABASE_URL must be exactly https://<project-ref>.supabase.co")

    for expected_role, token in actors.items():
        status, payload = request(base, key, token, "POST", "/rest/v1/rpc/get_my_role", {})
        expect_ok(expected_role + ": get_my_role", (status, payload))
        actual_role = role_from(payload)
        if actual_role != expected_role:
            raise CheckFailure("%s token resolved to role %r" % (expected_role, actual_role))
        print("PASS", expected_role + ": role claim matches")

        diag_status, diag_payload = request(
            base, key, token, "POST", "/rest/v1/rpc/gpneuro_http_role_diag", {}
        )
        expect_ok(expected_role + ": PostgREST role diagnostic", (diag_status, diag_payload))
        diag = diag_payload[0] if isinstance(diag_payload, list) and diag_payload else diag_payload
        if not isinstance(diag, dict):
            raise CheckFailure(expected_role + ": role diagnostic returned an unexpected shape")
        if diag.get("current_user") != "authenticated":
            raise CheckFailure(
                expected_role + ": PostgREST executed as DB role %r, expected 'authenticated'"
                % diag.get("current_user")
            )
        if diag.get("nodes_select") is not False:
            raise CheckFailure(
                expected_role + ": authenticated unexpectedly has nodes SELECT privilege"
            )
        print("PASS", expected_role + ": DB role=authenticated; nodes SELECT privilege=false")

        expect_ok(expected_role + ": get_nodes", request(
            base, key, token, "POST", "/rest/v1/rpc/get_nodes", {}
        ))
        expect_ok(expected_role + ": get_recent_commands", request(
            base, key, token, "POST", "/rest/v1/rpc/get_recent_commands",
            {"p_node": None, "p_limit": 10},
        ))

        for table in PROTECTED_TABLES:
            query = urllib.parse.urlencode({"select": "id", "limit": "1"})
            expect_denied(
                expected_role + ": direct SELECT " + table,
                request(base, key, token, "GET", "/rest/v1/%s?%s" % (table, query)),
            )

    expect_denied(
        "viewer: admin-only audit RPC",
        request(base, key, actors["viewer"], "POST", "/rest/v1/rpc/get_audit_events",
                {"p_since": "2000-01-01T00:00:00Z", "p_limit": 10}),
    )
    expect_ok(
        "admin: audit RPC",
        request(base, key, actors["admin"], "POST", "/rest/v1/rpc/get_audit_events",
                {"p_since": "2000-01-01T00:00:00Z", "p_limit": 10}),
    )
    expect_denied(
        "viewer: owner-only access-agent RPC",
        request(base, key, actors["viewer"], "POST", "/rest/v1/rpc/get_access_agents", {}),
    )
    expect_denied(
        "admin: owner-only access-agent RPC",
        request(base, key, actors["admin"], "POST", "/rest/v1/rpc/get_access_agents", {}),
    )
    expect_ok(
        "owner: access-agent RPC",
        request(base, key, actors["owner"], "POST", "/rest/v1/rpc/get_access_agents", {}),
    )
    print("RESULT: all read-only HTTP role-matrix checks passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CheckFailure as exc:
        print("FAIL:", str(exc), file=sys.stderr)
        sys.exit(1)
