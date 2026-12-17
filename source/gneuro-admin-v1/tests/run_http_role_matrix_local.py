#!/usr/bin/env python3
"""Obtain short-lived test-user access tokens in memory and run the HTTP matrix.

Only the isolated GP-neuro test project is allowed. Passwords and tokens are
never written to disk or printed. Use this from a trusted local Termux shell.
"""
import base64
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.request

BASE = "https://qwommrrrgtxfkduzhwde.supabase.co"
TIMEOUT = 20


def validate_publishable_key(key):
    """Accept only a modern publishable key or a legacy anon JWT."""
    if key.startswith("sb_secret_"):
        raise RuntimeError("Secret/service-role keys are forbidden; use a publishable/anon key.")
    if key.startswith("sb_publishable_"):
        return
    parts = key.split(".")
    if len(parts) == 3:
        try:
            payload = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        except (ValueError, UnicodeError, json.JSONDecodeError):
            claims = {}
        if claims.get("role") == "anon":
            return
        raise RuntimeError("JWT API key must have role=anon; service_role and user tokens are forbidden.")
    raise RuntimeError("Unrecognized API key format; use sb_publishable_... or legacy anon JWT.")


def access_token_role(token):
    """Read only the non-secret PostgREST role claim from the access token."""
    parts = token.split(".")
    if len(parts) != 3:
        raise RuntimeError("Auth returned an access token with an unexpected format.")
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        raise RuntimeError("Could not safely inspect the access-token role claim.")
    return claims.get("role")


def password_token(base, key, email, password):
    url = base + "/auth/v1/token?grant_type=password"
    body = json.dumps({"email": email, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body,
        headers={"apikey": key, "Content-Type": "application/json",
                 "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            payload = json.loads(response.read(1024 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # Never print the response body: auth errors may contain sensitive details.
        raise RuntimeError("Authentication failed (HTTP %d). Check email/password and confirmation." % exc.code)
    except urllib.error.URLError as exc:
        raise RuntimeError("Network error: " + type(exc.reason).__name__)
    token = payload.get("access_token")
    user = payload.get("user") or {}
    if not token or (user.get("email") or "").lower() != email.lower():
        raise RuntimeError("Authentication response did not match the requested account.")
    return token


def main():
    print("GP-neuro isolated TEST project only.")
    key = getpass.getpass("Supabase publishable/anon key (input hidden): ").strip()
    if not key:
        raise RuntimeError("API key is required.")
    validate_publishable_key(key)
    env = os.environ.copy()
    env["SUPABASE_URL"] = BASE
    env["SUPABASE_PUBLISHABLE_KEY"] = key

    accounts = (
        ("JWT_VIEWER", "Viewer email: "),
        ("JWT_ADMIN", "Admin email: "),
        ("JWT_OWNER", "Owner email: "),
    )
    for variable, prompt in accounts:
        email = input(prompt).strip()
        password = getpass.getpass(variable.replace("JWT_", "") + " password (input hidden): ")
        if not email or not password:
            raise RuntimeError("Email and password are required for all three accounts.")
        env[variable] = password_token(BASE, key, email, password)
        del password
        token_role = access_token_role(env[variable])
        if token_role != "authenticated":
            raise RuntimeError(variable.replace("JWT_", "") + " access token has unexpected PostgREST role %r; expected 'authenticated'." % token_role)
        print(variable.replace("JWT_", "") + ": authenticated; PostgREST role=authenticated; token kept in memory.")

    matrix = Path(__file__).with_name("http_role_matrix.py")
    if not matrix.is_file():
        raise RuntimeError("http_role_matrix.py is missing beside this helper.")
    result = subprocess.run([sys.executable, str(matrix)], env=env, check=False)
    return result.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, KeyboardInterrupt) as exc:
        print("STOP:", str(exc) or "cancelled", file=sys.stderr)
        sys.exit(1)
