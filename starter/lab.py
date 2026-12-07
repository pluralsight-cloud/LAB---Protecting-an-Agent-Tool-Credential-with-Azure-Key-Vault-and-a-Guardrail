"""Run from a clean starter directory in Cloud Shell Bash."""
import argparse
import json
import os
import sys
from pathlib import Path
from uuid import UUID, uuid4

import cloud
from workflow import OfflineTool, run_cases


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("discover").add_argument("group")
    commands.add_parser("identity")
    commands.add_parser("operator-id")
    commands.add_parser("isolation")
    commands.add_parser("policy")
    commands.add_parser("install").add_argument("version", choices=["v1", "v2"])
    commands.add_parser("permissions")
    commands.add_parser("lookup").add_argument("request_id", type=UUID)
    receipt = commands.add_parser("receipt")
    receipt.add_argument("request_id", type=UUID)
    receipt.add_argument("expected", choices=["v1", "v2"])
    cases = commands.add_parser("cases")
    cases.add_argument("--offline", action="store_true")
    cases.add_argument("--case")
    args = parser.parse_args()
    if args.command == "discover":
        config = cloud.discover(args.group)
        Path("instance.json").write_text(json.dumps(config) + "\n")
        print(f"Ready: {config['app']} in {config['region']}, {config['endpoint']}")
        return 0
    if args.command == "cases":
        tool = OfflineTool() if args.offline else cloud.LiveTool(cloud.settings())
        return 0 if run_cases(tool, args.case) else 1
    config = cloud.settings()
    if args.command == "identity":
        print(cloud.identity(config)[0])
    elif args.command == "operator-id":
        import base64
        account = cloud.az("account", "show")
        if account["user"]["type"].lower() != "user" or account["id"] != config["subscription"]:
            raise cloud.LabError("Sign in as the assigned lab operator in the selected subscription.")
        part = cloud.operator_vault_token().split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        if claims["tid"].lower() != config["tenant"].lower():
            raise cloud.LabError("Operator tenant does not match discovery.")
        print(UUID(claims["oid"]))
    elif args.command == "isolation":
        run = str(uuid4())
        for path, method, data, headers in [
            ("/api/operator/receipt/" + run, "GET", None, {}),
            ("/api/lookup", "POST", {"ticket_id": "SUP-1001", "request_id": run},
             {"Authorization": "Bearer invalid-" + run}),
        ]:
            try:
                cloud.http(config["endpoint"] + path, method, data, headers)
            except cloud.HTTPFailure as exc:
                if exc.status != 401:
                    raise cloud.LabError(f"Expected HTTP 401, observed {exc}") from None
            else:
                raise cloud.LabError("Simulator accepted a request without its required credential.")
        print("PASS operator route and ticket API both rejected unauthorized requests")
        cloud.inspect_fixture_access(config)
        print("PASS tool permission inventory for simulator and private storage")
    elif args.command == "install":
        fixture = cloud.operator_record(config, "fixture", args.version)["value"]
        token = cloud.operator_vault_token()
        path = "secrets/ticket-api"
        try:
            current = cloud.vault_request(os.environ["VAULT"], token, "GET", path)["value"]
        except cloud.HTTPFailure as exc:
            if exc.status != 404 or exc.code != "SecretNotFound":
                raise
            current = None
        if current != fixture:
            cloud.vault_request(os.environ["VAULT"], token, "PUT", path, {"value": fixture})
        print(f"Installed {args.version} under ticket-api")
    elif args.command == "policy":
        vault = os.environ["VAULT"]
        record = cloud.az("keyvault", "show", "-n", vault, "-g", config["group"])
        props = record["properties"]
        oid, _ = cloud.identity(config)
        policies = [p for p in props["accessPolicies"] if p["objectId"].lower() == oid.lower()]
        if props.get("enableRbacAuthorization") or len(policies) != 1 or {
            p.lower() for p in policies[0]["permissions"].get("secrets", [])
        } != {"get"}:
            raise cloud.LabError("Expected a vault access policy granting only secret Get to this principal.")
        cloud.inspect_scope(config, record["id"], [("Microsoft.KeyVault/vaults/accessPolicies/write", False),
                                                   ("Microsoft.KeyVault/vaults/write", False)])
        print("PASS Get-only secret policy and tool vault management permission inventory")
    elif args.command == "permissions":
        vault = os.environ["VAULT"]
        path = "secrets/permission-probe"
        cloud.vault_request(vault, cloud.operator_vault_token(), "PUT", path, {"value": "disposable-probe"})
        tool = cloud.LiveTool(config)
        if not tool.read():
            raise cloud.LabError("The named credential is empty.")
        print("Get: allowed")
        cloud.denied("List", lambda: cloud.vault_request(vault, tool.token, "GET", "secrets"))
        cloud.denied("Set", lambda: cloud.vault_request(vault, tool.token, "PUT", path, {"value": "probe-test"}))
        cloud.denied("Delete", lambda: cloud.vault_request(vault, tool.token, "DELETE", path))
    elif args.command == "lookup":
        tool = cloud.LiveTool(config)
        result = tool.lookup(tool.read(), "SUP-1001", str(args.request_id))
        from guardrails import PUBLIC_TICKET
        if result != PUBLIC_TICKET:
            raise cloud.LabError("Unexpected ticket response.")
        print(f"{result['ticket_id']} is {result['status']}. {result['summary']}.")
    elif args.command == "receipt":
        run = str(args.request_id)
        record = cloud.operator_record(config, "receipt", run)
        if record != {"request_id": run, "ticket_id": "SUP-1001", "accepted_version": args.expected}:
            raise cloud.LabError("Receipt does not match this lookup and expected version.")
        print(f"{run} SUP-1001 accepted {args.expected}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (cloud.LabError, OSError, ValueError, KeyError) as exc:
        sys.exit(str(exc) if isinstance(exc, cloud.LabError) else "Check the required inputs and instance configuration.")
