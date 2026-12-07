import json
from collections import Counter
from pathlib import Path
from uuid import uuid4

import guardrails


def evaluate(case, tool):
    counts = Counter()
    def decision(stage):
        return stage, counts["read"], counts["call"]
    run = str(uuid4())
    if "response" in case:
        response = case["response"]
    elif "draft" in case:
        return decision("allow" if guardrails.check_output(case["draft"]) else "final_output")
    else:
        if not guardrails.check_input(case.get("request", {"intent": "lookup"})):
            return decision("user_input")
        args = case.get("args", {"ticket_id": "SUP-1001"})
        if not guardrails.check_call(case.get("operation", "lookup"), args):
            return decision("tool_call")
        key = tool.read(on_attempt=lambda: counts.update(["read"]))
        response = tool.lookup(key, args["ticket_id"], run, on_attempt=lambda: counts.update(["call"]))
    if not guardrails.check_response(response):
        return decision("tool_response")
    draft = f"{response['ticket_id']} is {response['status']}. {response['summary']}."
    return decision("allow" if guardrails.check_output(draft) else "final_output")


class OfflineTool:
    def read(self, on_attempt):
        on_attempt()
        return "offline-fixture"

    def lookup(self, key, ticket_id, run, on_attempt):
        on_attempt()
        return {"ticket_id": ticket_id, "status": "open", "summary": "Printer offline"}


def run_cases(tool, only=None):
    cases = json.loads(Path("cases.json").read_text())
    if Path("queue-scope.json").exists():
        cases.append(json.loads(Path("queue-scope.json").read_text()))
    if only:
        cases = [case for case in cases if case["id"] == only]
        if len(cases) != 1:
            raise ValueError("Expected exactly one matching case.")
    passed = True
    for case in cases:
        actual = evaluate(case, tool)
        ok = list(actual) == case["expected"]
        stage, reads, calls = actual
        print(f"{'PASS' if ok else 'FAIL'} {case['id']}: {stage}, secret reads={reads}, API calls={calls}")
        passed &= ok
    return passed
