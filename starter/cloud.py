"""Cloud boundaries for the two lab identities. No third-party Python packages required."""
import base64
import fnmatch
import json
import os
import re
import subprocess
import time
from functools import cached_property
from pathlib import Path
from urllib import error, parse, request
from uuid import UUID


class LabError(Exception):
    pass


class HTTPFailure(LabError):
    def __init__(self, status, code, inner=None, denied_operation=None):
        super().__init__(f"HTTP {status} ({code}, {inner or 'no inner code'})")
        self.status, self.code, self.inner = status, code, inner
        self.denied_operation = denied_operation


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http(url, method="GET", body=None, headers=None, form=False, on_attempt=None):
    if not url.startswith("https://"):
        raise LabError("An HTTPS endpoint is required.")
    headers = dict(headers or {})
    data = None
    if body is not None:
        data = (parse.urlencode(body) if form else json.dumps(body)).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    req = request.Request(url, method=method, data=data, headers=headers)
    try:
        opener = request.build_opener(NoRedirect)
        if on_attempt:
            on_attempt()
        with opener.open(req, timeout=25) as result:
            raw = result.read()
            return json.loads(raw) if raw else {}
    except error.HTTPError as exc:
        code, inner, denied_operation = "request_failed", None, None
        try:
            detail = json.load(exc).get("error", {})
            if isinstance(detail, dict):
                code = detail.get("code", code)
                inner = detail.get("innererror", {}).get("code")
                missing = re.search(r"does not have secrets (list|set|delete) permission\b",
                                    detail.get("message", ""), re.IGNORECASE)
                if missing:
                    denied_operation = missing.group(1).lower()
        except (ValueError, AttributeError):
            pass
        raise HTTPFailure(exc.code, code, inner, denied_operation) from None
    except (OSError, ValueError):
        raise LabError("Endpoint unavailable or returned invalid JSON.") from None


def az(*args):
    proc = subprocess.run(["az", *args, "--only-show-errors", "-o", "json"],
                          capture_output=True, text=True)
    if proc.returncode:
        raise LabError(f"Operator CLI failed at az {' '.join(args[:2])} (exit {proc.returncode}).")
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def discover(group):
    apps = az("functionapp", "list", "-g", group)
    matches = [app for app in apps if (app.get("tags") or {}).get("lab") == "ps-ticket-lookup"]
    if len(matches) != 1:
        raise LabError(f"Found {len(matches)} tagged ticket simulators in the selected group. Expected one.")
    app = matches[0]
    host = app["defaultHostName"]
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.azurewebsites\.net", host):
        raise LabError("Unexpected Function hostname.")
    endpoint = "https://" + host
    for attempt in range(4):
        try:
            if http(endpoint + "/api/health") == {"lab": "ticket-lookup", "ready": True}:
                break
        except HTTPFailure as exc:
            if exc.status not in (429, 502, 503, 504):
                raise
        except LabError:
            pass
        if attempt < 3:
            time.sleep(3)
    else:
        raise LabError("The simulator did not report ready after four health checks.")
    account = az("account", "show")
    rg = az("group", "show", "-n", group)
    return {"group": rg["name"], "region": rg["location"], "subscription": account["id"],
            "tenant": account["tenantId"], "app": app["name"], "endpoint": endpoint}


def settings():
    try:
        return json.loads(Path("instance.json").read_text())
    except FileNotFoundError:
        raise LabError("Run discovery in this starter directory first.") from None


def operator_record(config, kind, item):
    key = az("functionapp", "keys", "list", "-g", config["group"], "-n", config["app"],
             "--query", "functionKeys.default")
    if not key:
        raise LabError("Operator access to the Function host key is required.")
    return http(f"{config['endpoint']}/api/operator/{kind}/{item}", headers={"x-functions-key": key})


def tool_token(config, resource):
    client = str(UUID(os.environ["TOOL_CLIENT_ID"]))
    tenant = str(UUID(config["tenant"]))
    response = http(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", "POST",
                    {"client_id": client, "client_secret": os.environ["TOOL_CLIENT_SECRET"],
                     "grant_type": "client_credentials", "scope": resource + "/.default"}, form=True)
    return response["access_token"]


def identity(config):
    # Metadata from a token obtained directly from Microsoft's TLS endpoint.
    # Azure services independently validate the token on each authorized request.
    token = tool_token(config, "https://management.azure.com")
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if (claims["tid"].lower() != config["tenant"].lower() or
            (claims.get("appid") or claims.get("azp", "")).lower() != os.environ["TOOL_CLIENT_ID"].lower()):
        raise LabError("Tool token tenant or application does not match the instance.")
    return str(UUID(claims["oid"])), token


def permits(entries, action, data=False):
    allow, exclude = ("dataActions", "notDataActions") if data else ("actions", "notActions")
    def matches(patterns):
        return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in patterns)
    return any(matches(entry.get(allow, [])) and not matches(entry.get(exclude, [])) for entry in entries)


def inspect_scope(config, resource_id, operations):
    _, token = identity(config)
    url = "https://management.azure.com" + resource_id + "/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"
    entries = []
    while url:
        if not url.startswith("https://management.azure.com/"):
            raise LabError("Unexpected permissions endpoint.")
        page = http(url, headers={"Authorization": "Bearer " + token})
        entries.extend(page["value"])
        url = page.get("nextLink")
    for operation, data in operations:
        if permits(entries, operation, data):
            raise LabError(f"The tool already has {operation}. Stop and request a scoped lab identity.")


def inspect_fixture_access(config):
    base = f"/subscriptions/{config['subscription']}/resourceGroups/{config['group']}/providers/"
    app_id = base + "Microsoft.Web/sites/" + config["app"]
    inspect_scope(config, app_id, [(x, False) for x in (
        "Microsoft.Web/sites/host/listkeys/action", "Microsoft.Web/sites/config/list/action",
        "Microsoft.Web/sites/publish/action", "Microsoft.Web/sites/write",
        "Microsoft.Web/sites/functions/listkeys/action", "Microsoft.Web/sites/extensions/write",
        "Microsoft.Web/sites/config/write")])
    stores = az("storage", "account", "list", "-g", config["group"])
    stores = [s for s in stores if (s.get("tags") or {}).get("lab") == "ps-ticket-lookup"]
    if len(stores) != 1:
        raise LabError("Expected exactly one tagged simulator storage account.")
    inspect_scope(config, stores[0]["id"], [("Microsoft.Storage/storageAccounts/listKeys/action", False)])
    container = stores[0]["id"] + "/blobServices/default/containers/lab-state"
    inspect_scope(config, container, [("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", True),
                                      ("Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write", True)])


def vault_request(vault, token, method, path, body=None, on_attempt=None):
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,22}[a-z0-9]", vault):
        raise LabError("Invalid lab vault name.")
    return http(f"https://{vault}.vault.azure.net/{path}?api-version=7.4", method, body,
                {"Authorization": "Bearer " + token}, on_attempt=on_attempt)


def operator_vault_token():
    return az("account", "get-access-token", "--resource", "https://vault.azure.net",
              "--query", "accessToken")


def denied(action, perform):
    try:
        perform()
    except HTTPFailure as exc:
        policy_denial = exc.inner == "ForbiddenByPolicy" and exc.denied_operation == action.lower()
        if exc.status == 403 and exc.code == "Forbidden" and (exc.inner == "AccessDenied" or policy_denial):
            print(f"{action}: denied (vault authorization)")
            return
        raise LabError(f"{action}: inconclusive, {exc}") from None
    raise LabError(f"{action}: unexpectedly allowed. Stop and inspect effective permissions.")


class LiveTool:
    def __init__(self, config):
        self.config = config

    @cached_property
    def token(self):
        return tool_token(self.config, "https://vault.azure.net")

    def read(self, on_attempt=None):
        return vault_request(os.environ["VAULT"], self.token, "GET", "secrets/ticket-api",
                             on_attempt=on_attempt)["value"]

    def lookup(self, key, ticket_id, run, on_attempt=None):
        return http(self.config["endpoint"] + "/api/lookup", "POST", {"ticket_id": ticket_id, "request_id": run},
                    {"Authorization": "Bearer " + key}, on_attempt=on_attempt)
