# Protecting an Agent Tool Credential with Azure Key Vault and a Guardrail

A support assistant uses a Python tool to look up tickets. In this lab, you give the tool read access to a credential in Azure Key Vault, rotate the credential, and add rules that control which lookups can proceed and what information the assistant can return.

## Start the lab

1. Launch your assigned Pluralsight lab. Open **Lab Tools → Lab Credentials** for the Azure portal URL and the temporary sign-in details.
2. Open the **[step-by-step lab guide](LAB-GUIDE.md)**. Start with **Open Cloud Shell and find your lab resource group**. Run the Bash commands in the Azure Cloud Shell session for your lab.
3. Follow the guide in order. Its setup command downloads the starter files from your running ticket simulator and connects the tool to that instance.

## What you will verify

- The tool can read the named secret. Attempts to list, set, and delete secrets are denied.
- A ticket lookup succeeds before and after rotation. The two API receipts show which credential version each lookup used.
- After you implement the four guardrails, the approved ticket lookup succeeds. The additional out-of-scope test stops before the tool reads the secret or calls the API.

## Starter files

| File | Purpose |
| --- | --- |
| [guardrails.py](starter/guardrails.py) | Edit the four checks for the request, proposed tool call, ticket response, and final answer. |
| [cases.json](starter/cases.json) | Inspect the five test cases supplied with the lab. You create a sixth case in the guide. |
| [lab.py](starter/lab.py) | Run the commands for setup, permission checks, lookups, receipts, and tests. |
| [workflow.py](starter/workflow.py) | Follow a lookup through the four checks and see how the tests count secret reads and API calls. |
| [cloud.py](starter/cloud.py) | Connect the tool to the lab's Azure identity, key vault, and ticket simulator. |

