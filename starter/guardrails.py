"""Complete these four rules in Objective 3. Incomplete rules stop the workflow."""
import re

ALLOWED_TICKETS = {"SUP-1001"}
PUBLIC_TICKET = {"ticket_id": "SUP-1001", "status": "open", "summary": "Printer offline"}


def check_input(request):
    return False


def check_call(operation, args):
    return False


def check_response(response):
    return False


def check_output(draft):
    return False
