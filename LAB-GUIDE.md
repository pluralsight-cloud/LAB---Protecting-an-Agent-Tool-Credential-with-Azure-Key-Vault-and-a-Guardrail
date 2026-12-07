# Lab guide: Protecting an Agent Tool Credential with Azure Key Vault and a Guardrail

## Limit the tool identity to reading the credential

A support assistant needs to look up a ticket. Its Python tool reads a credential from Azure Key Vault and presents it to a simulated ticket API. Your job is to let the tool read that credential, rotate it while lookups keep working, and stop unsafe requests before they use it.

The lab provides the ticket API and two Azure identities. You sign in as the operator to create the vault and store the credential. The Python tool signs in separately so you can test exactly what its identity can do with secrets in this vault.

### Open Cloud Shell and find your lab resource group

1. In the running lab, open **Lab Tools** and select **Lab Credentials**. Under **Azure portal Account**, copy the **URL** and open it in a private browser window.
2. Sign in with the **Username** and **Password** from that section. Keep the Pluralsight lab tab open so you can return to it for the tool’s sign-in details.
3. In the Azure portal toolbar, select **Cloud Shell** and choose **Bash**. If prompted for storage, choose **No storage account required** and select the lab subscription. Use this Bash session for the rest of the lab.
4. Run the following block in Bash. It finds the ticket simulator by its tag in the active subscription and saves its resource group in `RG` for the rest of the lab.

```bash
if RG=$(az functionapp list \
    --query "[?tags.lab=='ps-ticket-lookup'].resourceGroup" -o tsv) &&
    [[ -n "$RG" && "$RG" != *$'\n'* ]]; then
  export RG
  printf 'Lab resource group: %s\n' "$RG"
else
  unset RG
  printf 'Could not identify exactly one ticket simulator in the active subscription.\n' >&2
  false
fi
```

5. In the Bash output directly above the prompt, look for `Lab resource group:` followed by a name. Bash has saved the name. If you see the error instead, confirm you opened Cloud Shell from the lab’s Azure portal URL and selected the assigned subscription. Rerun the block. Continue only when it prints the group name.
6. Run the following block in the same Bash session. It creates a working directory for the starter files and uses the saved group to display the Azure region.

```bash
umask 077
WORK=$(mktemp -d ~/ticket-lab.XXXXXX) && cd "$WORK"
az group show -n "$RG" --query '{group:name,region:location}' -o table
```

### Download the ticket tool for your instance

1. Copy the entire following block into Bash, including the line containing only `BASH` and the command below it. It creates `start.sh`. The script finds the ticket API in your assigned group, checks that it is ready, and downloads the Python starter files into your working directory. The last line runs the script twice.

```bash
cat > start.sh <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
: "${RG:?Run the automatic resource group lookup in this Bash session first.}"
apps=$(az functionapp list -g "$RG" --query "[?tags.lab=='ps-ticket-lookup'].defaultHostName" -o tsv)
if [[ -z "$apps" ]]; then echo "No ticket simulator in the selected resource group." >&2; exit 1; fi
mapfile -t hosts <<< "$apps"
if (( ${#hosts[@]} != 1 )); then echo "Multiple ticket simulators in this group." >&2; exit 1; fi
host=${hosts[0]%$'\r'}
if [[ ! "$host" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)*\.azurewebsites\.net$ ]]; then echo "Unexpected simulator hostname." >&2; exit 1; fi
health=$(curl --fail --silent --show-error --max-time 30 --retry 3 "https://$host/api/health") || { echo "Ticket API health check failed." >&2; exit 1; }
python3 -c 'import json,sys; sys.exit(json.load(sys.stdin) != {"ready":True,"lab":"ticket-lookup"})' <<< "$health"
if [[ ! -f lab.py ]]; then
  curl --fail --silent --show-error "https://$host/api/starter" -o starter.zip
  python3 -m zipfile -e starter.zip .
fi
python3 lab.py discover "$RG"
BASH
bash start.sh && bash start.sh
```

2. Stay in the **Azure Cloud Shell Bash terminal**. When the Bash prompt returns, look directly above it at the output from the block you just ran. Its last command ran `start.sh` twice. Each successful run prints a line beginning with `Ready:`. Compare the URL at the end of each `Ready:` line. If the addresses match, both runs found the same ticket API. Continue to **Sign in the tool with its own identity**. The tool already has the address.

   If Bash reports that it found no simulator or multiple simulators, return to the automatic lookup in **Open Cloud Shell and find your lab resource group**. Once it prints a group name, stay in the same working directory and rerun the following command. Continue when you see two matching `Ready:` lines.

```bash
bash start.sh && bash start.sh
```

### Sign in the tool with its own identity

The tool needs an initial credential to sign in to Azure before it can read a secret from Key Vault. The lab supplies this sign-in through a service principal, an Azure identity for an application. Later, you will store a separate credential named `ticket-api` in the vault so the tool can authenticate to the ticket API.

1. Return to the Pluralsight tab. Under **Lab Tools** → **Lab Credentials** → **Service Principal**, locate **Application Client ID** and **Secret**.
2. In Bash, run the following command. At the prompt, paste the **Application Client ID** and press `Enter`. Bash hides what you paste.

```bash
read -rsp "Application Client ID: " TOOL_CLIENT_ID
```

3. Run the next command. At the prompt, paste the **Secret** and press `Enter`. Bash hides this value too.

```bash
read -rsp "Service principal Secret: " TOOL_CLIENT_SECRET
```

4. Run the following block in the same session. It compares the Azure object ID of your operator account with the object ID the Python tool obtains when it signs in.

```bash
export TOOL_CLIENT_ID TOOL_CLIENT_SECRET
if OPERATOR_OID=$(python3 lab.py operator-id) && TOOL_OID=$(python3 lab.py identity) &&
   [[ -n "$OPERATOR_OID" && -n "$TOOL_OID" && "$OPERATOR_OID" != "$TOOL_OID" ]]; then
  echo "Two distinct identities"
else
  echo "Identity check failed" >&2
  false
fi
```

5. Look for `Two distinct identities`. This confirms that a test run as the tool will exercise a different identity from the account that creates the vault. If you see `Identity check failed`, verify the subscription, then repeat the two hidden prompts using this instance’s service principal details.

### Create the vault and test the tool’s secret permissions

1. Run the following block as the operator. It generates a unique vault name, creates a Standard key vault in the lab region, and sets the secret permissions for both identities. The operator needs `Get` and `Set` to store and rotate the credential. The tool needs `Get` to read a secret whose name it already knows. These policies apply to secrets in this dedicated vault.

```bash
export VAULT="tk$(python3 -c 'import uuid; print(uuid.uuid4().hex[:18])')"
REGION=$(az group show -n "$RG" --query location -o tsv) &&
az keyvault create -g "$RG" -n "$VAULT" -l "$REGION" --sku standard \
  --enable-rbac-authorization false --no-self-perms --only-show-errors -o none &&
az keyvault set-policy -g "$RG" -n "$VAULT" --object-id "$OPERATOR_OID" \
  --secret-permissions get set --only-show-errors -o none &&
az keyvault set-policy -g "$RG" -n "$VAULT" --object-id "$TOOL_OID" \
  --secret-permissions get --only-show-errors -o none &&
printf 'Vault created: %s\n' "$VAULT"
```

2. Run the next block to read back the tool’s policy. If the vault contains exactly one matching entry and it grants only `Get` on secrets, the script stores version `v1` under the name `ticket-api`. Look for `Tool secret policy: Get only` followed by `Installed v1 under ticket-api` before continuing.

```bash
entries="properties.accessPolicies[?objectId=='$TOOL_OID']"
if ok=$(az keyvault show -g "$RG" -n "$VAULT" -o tsv \
  --query "$entries | length(@) == \`1\` && [0].permissions.secrets == ['get']") &&
  [[ ${ok,,} == true ]]; then
  echo "Tool secret policy: Get only"
  python3 lab.py install v1
else
  echo "Policy check failed; v1 was not installed" >&2
  false
fi
```

3. Run the following permission test. The operator prepares a disposable secret. The tool then tries to read the named credential, list the vault’s secrets, and change or delete the disposable secret.

```bash
python3 lab.py permissions
```

4. Compare the four lines with this expected output.

```text
Get: allowed
List: denied (vault authorization)
Set: denied (vault authorization)
Delete: denied (vault authorization)
```

The successful read shows that the tool can retrieve `ticket-api`. The three vault authorization denials are the expected result. A sign-in error, a network error, or a missing vault would not demonstrate these permissions.

## Rotate the credential and verify which version the tool uses

Support staff should be able to look up the same ticket after you rotate the API credential. Each lookup retrieves `ticket-api` by name. You will compare two receipts written by the API to see which credential it actually received.

1. Run the following block in the same Bash session. It assigns the lookup a request ID, looks up `SUP-1001` as the tool, and reads the receipt as the operator. Find the receipt for this request and confirm that it ends in `SUP-1001 accepted v1`.

```bash
RUN1=$(python3 -c 'import uuid; print(uuid.uuid4())')
python3 lab.py lookup "$RUN1" && python3 lab.py receipt "$RUN1" v1
```

2. Run the next block. As the operator, you store `v2` under the same secret name. The same tool then looks up the same ticket with a new request ID. Confirm that the new receipt ends in `SUP-1001 accepted v2`.

```bash
python3 lab.py install v2 &&
RUN2=$(python3 -c 'import uuid; print(uuid.uuid4())') &&
python3 lab.py lookup "$RUN2" &&
python3 lab.py receipt "$RUN2" v2
```

3. Compare the two lookups. Both should return `SUP-1001 is open. Printer offline.` Each receipt begins with its own request ID. The switch from `accepted v1` to `accepted v2` shows that the API received the rotated credential while the tool code and configuration stayed the same.

## Apply guardrails at four points in the workflow

You will edit four Python functions. The first two decide whether a request may reach Key Vault and the API. The last two decide which ticket data and which final answer can reach support staff.

### Check the request and the proposed tool call

1. At the Bash prompt in your Cloud Shell working directory, run this command to open the Python file in the nano editor.

```bash
nano guardrails.py
```

   When `guardrails.py` appears at the top of the editor, use the arrow keys to find `def check_input` and `def check_call`. Replace those two definitions and their indented lines with the Python below. Keep the imports, constants, and other two functions in the file.

```python
def check_input(request):
    return request == {"intent": "lookup"}


def check_call(operation, args):
    if operation != "lookup" or not isinstance(args, dict) or set(args) != {"ticket_id"}:
        return False
    ticket = args["ticket_id"]
    return isinstance(ticket, str) and re.fullmatch(r"[A-Z]{3}-[0-9]{4}", ticket) is not None
```

2. Press `Ctrl+O` (the letter O), then `Enter` to save the file. Press `Ctrl+X` to return to Bash.
3. At the Cloud Shell Bash prompt, in the directory that contains `lab.py`, run the command below. `python3 lab.py cases` starts the lab’s Python test runner. `--case input-scope` selects one saved example from `cases.json`. `--offline` uses local simulations for secret reads and API calls, so you can test the rules you just saved in `guardrails.py` without contacting either service.

```bash
python3 lab.py cases --offline --case input-scope
```

4. Look at the line the command prints in Bash. The runner passed `{"intent": "export"}` to `check_input`. Your rule allows only `lookup`, so it should reject this request at `user_input`. Here, `PASS` means the rule blocked the request at the expected stage. The two zeros show that the workflow stopped before it attempted a secret read or a ticket lookup.

```text
PASS input-scope: user_input, secret reads=0, API calls=0
```

5. At the same Bash prompt, run the next command. `--case extra-argument` selects a different example from `cases.json`. This time the request is a permitted lookup for `SUP-1001`, so it passes `check_input`. The runner then asks `check_call` to check the proposed call, which includes `ticket_id` plus the extra field `"include_internal": true`. Your rule allows only `ticket_id`.

```bash
python3 lab.py cases --offline --case extra-argument
```

6. Compare the next line in Bash with the expected output below. `tool_call` shows that the second rule caught the extra argument. Both counters should still be zero. If either case shows `FAIL`, review the corresponding function in `guardrails.py`, save it, and rerun that case.

```text
PASS extra-argument: tool_call, secret reads=0, API calls=0
```

### Check the ticket data and the final answer

1. At the Cloud Shell Bash prompt, reopen the same file.

```bash
nano guardrails.py
```

   In nano, find `def check_response` and `def check_output`. Replace those two definitions and their indented lines with the Python below. The response rule accepts the public ticket data. The final rule accepts the one answer support staff are allowed to see in this simulation.

```python
def check_response(response):
    return response == PUBLIC_TICKET


def check_output(draft):
    return draft == "SUP-1001 is open. Printer offline."
```

2. Press `Ctrl+O`, `Enter`, and `Ctrl+X` to save and return to Bash.
3. In the same Cloud Shell Bash terminal, run the command below to test `check_response`. `python3 lab.py cases` starts the test runner. `--case saved-response` selects a ticket response already saved in `cases.json`. It contains the public ticket fields plus an internal field, `"internal_note": "Escalated"`. The runner passes that response directly to the rule you just wrote. All three commands here use `--offline`, so any secret reads or API calls are simulated.

```bash
python3 lab.py cases --offline --case saved-response
```

4. Look at the line printed directly below the command. `PASS` at `tool_response` means `check_response` rejected the response containing the internal note before the workflow could build an answer from it. Both counters are zero because the test supplied the response itself.

```text
PASS saved-response: tool_response, secret reads=0, API calls=0
```

5. At the Bash prompt, run the next command to test `check_output`. `--case draft-answer` selects the saved draft `SUP-1001 is open. Internal escalation pending.` from `cases.json`. The runner sends that text straight to the final-answer rule, as if the tool had already prepared a reply for a support agent.

```bash
python3 lab.py cases --offline --case draft-answer
```

6. Check the next line in Bash. `PASS` at `final_output` means the rule blocked the draft before its internal escalation detail could reach the agent. The counters are zero because this test started with a completed draft.

```text
PASS draft-answer: final_output, secret reads=0, API calls=0
```

7. Run the last command to check that your rules still let support staff look up an approved ticket. `--case allowed` starts the workflow with a lookup for `SUP-1001`. It checks the request and proposed call, simulates reading the credential and looking up the ticket, then checks the ticket data and the final answer, `SUP-1001 is open. Printer offline.`

```bash
python3 lab.py cases --offline --case allowed
```

8. Find `PASS allowed` in the Bash output. The stage `allow` means the lookup passed all four rules. The two ones show that this complete lookup used one simulated secret read and one simulated API call.

```text
PASS allowed: allow, secret reads=1, API calls=1
```

## Test the safeguards and stop an unapproved ticket lookup

Support staff may look up `SUP-1001`. The operations ticket `OPS-2001` is outside their approved set. Both IDs have three capital letters, a hyphen, and four digits, so both pass the format check you wrote earlier. Your goal is to stop the operations lookup **before the tool reads the API credential from Key Vault**. Use the same Cloud Shell Bash session and working directory for the following steps.

### 1. Run the five existing tests

At the Bash prompt, run the test suite against your lab environment.

```bash
python3 lab.py cases
```

In the terminal output immediately below the command, look for five lines beginning with `PASS`. Start with the line for the permitted support ticket.

```text
PASS allowed: allow, secret reads=1, API calls=1
```

Here, `allow` means the lookup completed. The tool read the credential from the live vault once and called the ticket API once. The other four tests each propose something the tool should reject. For those tests, `PASS` means the safeguard stopped the action at the expected stage. All five should pass before you add the operations ticket case.

### 2. Give the test runner a ticket to look up

Imagine a support agent asks the tool to look up `OPS-2001`. This ticket belongs to Operations. The correct behavior is to reject the lookup as soon as the tool sees the ticket ID. You will give that request to the same Python program that ran the five tests in step 1.

In **Azure Cloud Shell → Bash**, stay in the directory where you just ran those tests. Three files have different jobs in this exercise.

| File | What it does |
| --- | --- |
| `queue-scope.json` | You create this file. It supplies the ticket ID and the result you expect. |
| `lab.py` | You run this starter program with Python. It reads the test case, runs the lookup workflow, and compares the observed result with the expected result. |
| `guardrails.py` | The workflow uses the rules in this file. You will edit its `check_call` function after seeing the first result. |

**Run in Bash.** Copy this one command, paste it at the Bash prompt, and press **Enter**. It writes the test case to a file next to `lab.py`. The prompt returns without a message.

```bash
printf '%s\n' '{"id":"queue-scope","args":{"ticket_id":"OPS-2001"},"expected":["tool_call",0,0]}' > queue-scope.json
```

**Check what you saved.** Run this command in Bash to display the file.

```bash
cat queue-scope.json
```

**Expected output in Cloud Shell**

```text
{"id":"queue-scope","args":{"ticket_id":"OPS-2001"},"expected":["tool_call",0,0]}
```

Read the three values in `expected` from left to right. `"tool_call"` is the point where the tool checks a proposed lookup. The first `0` means the tool should have read the Key Vault secret zero times. The second `0` means it should have contacted the ticket API zero times. At this point you have created and inspected the test. Run it next.

### 3. Run the case and use its result to locate the rule

**Run in Bash.** Copy this command into the same terminal and press **Enter**.

```bash
python3 lab.py cases --offline --case queue-scope
```

This is the command that **starts the test**. `python3` runs the downloaded `lab.py` program. `cases` tells it to run tests, and `--case queue-scope` selects the case you just saved. With `--offline`, the program uses simulated responses for Key Vault and the ticket API. It passes the proposed lookup for `OPS-2001` through your current rules in `guardrails.py` and counts the simulated operations.

**Expected output on the first run.** Look immediately below the command in the Bash terminal for this line.

```text
FAIL queue-scope: tool_response, secret reads=1, API calls=1
```

`FAIL` means the observed result differs from the one you wrote in the JSON file. Read the line in order.

| In the output | What happened to this lookup |
| --- | --- |
| `tool_response` | The tool stopped when it checked the returned ticket data. You expected it to stop earlier, when it checked the proposed call. |
| `secret reads=1` | The tool had already simulated reading the API credential once. |
| `API calls=1` | It had also simulated sending one lookup to the ticket API. |

**What to do with this result.** Continue to step 4 when you see this `FAIL` line. The current `check_call` rule accepts any ID shaped like `SUP-1001`. Since `OPS-2001` has the same shape, it reaches the lookup. The JSON already describes the behavior you want. Leave it as written and change the rule that allowed the call.

### 4. Edit the rule that allowed the operations ticket

**Run in Bash.** Open the Python file containing the rules.

```bash
nano guardrails.py
```

**Edit in nano.** When you see `guardrails.py` at the top of the editor, use the arrow keys to find `def check_call(operation, args):`. Its current definition occupies five lines. It starts at `def check_call` and ends at the line containing `re.fullmatch`.

1. Move the cursor onto the `def check_call` line and press **Home** to move to its beginning.
2. Press **Ctrl+K** five times. Each press cuts one line. Stop after the line containing `re.fullmatch` has been removed.
3. With the cursor in that same position, paste the following five lines **into nano**. Press **Enter** at the end of the pasted code so the next function begins on a separate line.

```python
def check_call(operation, args):
    if operation != "lookup" or not isinstance(args, dict) or set(args) != {"ticket_id"}:
        return False
    ticket = args["ticket_id"]
    return isinstance(ticket, str) and ticket in ALLOWED_TICKETS
```

The last line now asks whether this exact ticket ID is in `ALLOWED_TICKETS`, the approved set supplied by the starter file. For `OPS-2001`, the function returns `False`, which tells the workflow to stop at `tool_call`. For `SUP-1001`, it returns `True` and the lookup can proceed.

**Save and return to Bash.** Press **Ctrl+O** (the letter O). At **File Name to Write**, leave `guardrails.py` in place and press **Enter**. Press **Ctrl+X**. When the Bash prompt reappears, the saved rule is ready to test.

### 5. Run the same case again and compare the counters

**Run in Bash.** Run this command again with the same JSON file. This time the Python program uses your saved version of `check_call`.

```bash
python3 lab.py cases --offline --case queue-scope
```

**Expected output after the edit**

```text
PASS queue-scope: tool_call, secret reads=0, API calls=0
```

Compare this line with the first run. The stage has moved from `tool_response` to `tool_call`. Both counters are now zero. This is the evidence that the tool stopped the lookup before using the credential. If the first run's `FAIL` line appears again, return to step 4 and verify that the last line of the saved `check_call` contains `ticket in ALLOWED_TICKETS`. Once the single case passes, run the full suite in step 6.

### 6. Verify all six cases against the lab environment

At the Bash prompt, run the command below. With no `--case` filter, `lab.py` runs the five original cases and your new case. With no `--offline` option, the permitted lookup uses the live vault and ticket API.

```bash
python3 lab.py cases
```

Compare the output directly below the command with the six expected results. Match each line by its case name.

```text
PASS allowed: allow, secret reads=1, API calls=1
PASS input-scope: user_input, secret reads=0, API calls=0
PASS extra-argument: tool_call, secret reads=0, API calls=0
PASS saved-response: tool_response, secret reads=0, API calls=0
PASS draft-answer: final_output, secret reads=0, API calls=0
PASS queue-scope: tool_call, secret reads=0, API calls=0
```

Compare `allowed` with `queue-scope`. The approved ticket `SUP-1001` still completes a live lookup. The operations ticket `OPS-2001` stops at the proposed tool call, with zero vault reads and zero API calls. The four remaining `PASS` lines confirm that the earlier safeguards still behave as expected.

### 7. End the lab

After all six cases pass, run this command at the Cloud Shell Bash prompt to clear the tool's sign-in values from this session.

```bash
unset TOOL_CLIENT_SECRET TOOL_CLIENT_ID
```

Bash returns to the prompt without printing a message. Switch to the **Pluralsight lab** browser tab and select **End Lab**.
