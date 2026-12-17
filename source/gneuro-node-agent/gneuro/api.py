import json
import socket
import urllib.error
import urllib.request

TIMEOUT = 45


class ApiError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


class Api(object):
    """Тонкий клиент PostgREST: только POST /rest/v1/rpc/<fn>."""

    def __init__(self, cfg, auth, opener=None):
        self.cfg = cfg
        self.auth = auth
        self._open = opener or self._http

    def _http(self, url, payload, headers, timeout=TIMEOUT):
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:600]
            code = "http_%s" % exc.code
            message = detail
            try:
                parsed = json.loads(detail)
                if isinstance(parsed, dict):
                    code = parsed.get("code") or code
                    message = parsed.get("message") or detail
            except ValueError:
                pass
            raise ApiError(code, message)
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise ApiError("timeout", str(reason) or "request timed out")
            raise ApiError("network", str(reason))
        except (TimeoutError, socket.timeout) as exc:
            raise ApiError("timeout", str(exc) or "request timed out")
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError:
            raise ApiError("invalid_json", raw[:200])

    def rpc(self, name, params, retry_auth=True):
        session = self.auth.ensure()
        url = self.cfg.supabase_url + "/rest/v1/rpc/" + name
        headers = {
            "apikey": self.cfg.anon_key,
            "Authorization": "Bearer " + session.access_token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            return self._open(url, params, headers)
        except ApiError as exc:
            if retry_auth and exc.code in ("http_401", "PGRST301"):
                self.auth.refresh()
                return self.rpc(name, params, retry_auth=False)
            raise

    # --- конкретные вызовы, контракты сверены с pg_get_functiondef ---

    def claim_next_command(self):
        """claim_next_command(p_node uuid) RETURNS jsonb|null"""
        return self.rpc("claim_next_command", {"p_node": self.cfg.node_id})

    def get_command_status(self, command_id):
        """get_command_status(p_command_id uuid) RETURNS jsonb."""
        return self.rpc("get_command_status", {"p_command_id": command_id})

    def finish_command(self, command_id, claim_token, status, result, error_code=None):
        """finish_command(p_command_id uuid, p_claim_token uuid, p_status text,
        p_result jsonb, p_error_code text) RETURNS void"""
        return self.rpc(
            "finish_command",
            {
                "p_command_id": command_id,
                "p_claim_token": claim_token,
                "p_status": status,
                "p_result": result or {},
                "p_error_code": error_code,
            },
        )

    def report_node_telemetry(self, payload):
        """report_node_telemetry(p_payload jsonb) RETURNS void"""
        return self.rpc("report_node_telemetry", {"p_payload": payload})

    def report_service_status(self, services):
        """report_service_status(p_services jsonb) RETURNS void — АРГУМЕНТ p_services, не p_payload."""
        return self.rpc("report_service_status", {"p_services": services})
