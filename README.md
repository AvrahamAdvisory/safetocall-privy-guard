# SafeToCall guard key for a Privy 2-of-2 wallet (demo)

An AI agent can sign for a Privy server wallet, but it cannot sign **alone**.
The wallet is owned by a Privy key quorum with two P-256 keys and
`authorization_threshold: 2`:

| key | held by | signs when |
|---|---|---|
| agent key | the agent | it wants to make a transaction |
| guard key | **the customer**, inside `guard.py` on the customer's machine | SafeToCall's verdict for every address the transaction touches is not `stop` (see the policy below) |

Privy refuses a request that does not carry both signatures (measured: HTTP 401).

This is a demo, MIT licensed. It is not affiliated with or endorsed by Privy.
SafeToCall: <https://safetocall.xyz>

## How it works

SafeToCall reads and never writes. It never signs, sends or approves anything,
and it never holds a key. So the second key does not live with SafeToCall. It
lives with the customer, in a small open guard that:

1. receives the exact Privy request the agent wants to send (URL, body, `privy-*` headers);
2. asks SafeToCall (public MCP endpoint `https://safetocall.xyz/mcp`, tool
   `check_contract_before_send`) about the `to` address **and** about the
   spender / operator / token inside approval calldata;
3. signs that exact request with the guard key, or refuses.

The guard signs the exact request (Privy signs canonical JSON of method + URL +
body + `privy-*` headers), so the agent cannot take a guard signature for one
transaction and use it for another (measured: HTTP 401).

If SafeToCall is down, slow, or rate-limited, the guard refuses ("fail
closed"). The customer can change the policy, run several guards, or remove the
guard key from the quorum. SafeToCall has no say in any of that.

## Measured results (2026-12-11)

Run on 2026-12-11, 18:18-18:19 UTC, on Base (chain 8453). Every call was
`eth_signTransaction` with value 0. Nothing was broadcast. The demo wallet
`0xA62F0e6EC564c76dcD0D60b809E37bA75f807989` was never funded; its Base balance
was 0 wei at start and end.

The full log is [`results/run_2026-12-11.log`](results/run_2026-12-11.log).
The setup run that created the key quorum and the wallet (18:11 UTC) is
[`results/run_initial_2026-12-11.log`](results/run_initial_2026-12-11.log).

**Please note:** these logs were made with an earlier version of this code,
before the audit records (`Decision.answers`, `decision_record`, `audit.jsonl`)
were added and before the stop / caution addresses became settings. They were
not re-run. In the published logs the stop and caution addresses are replaced
by `<STOP_ADDRESS>` and `<CAUTION_ADDRESS>`, and Privy ids by placeholders such
as `<WALLET_ID>`; timings and HTTP codes are as measured. A few log labels
differ from the current script, and the notes at the end of the log explain
which latency lines are not valid.

| # | condition | SafeToCall verdict | guard | expected HTTP | measured HTTP (Privy time) |
|---|---|---|---|---|---|
| 1 | agent + guard sign a tx to the Base WETH predeploy (`deposit()`, value 0) | `no_flags_found` | signed | 200 | **200** (287 ms); signed tx decoded locally: type 2, chain 8453, signer = the wallet |
| 1b | agent + guard, target = an address returned as `caution` | `caution` | signed, reason logged | 200 | **200** (313 ms) |
| 2a | target = an address returned as `stop` | `stop` | refused | 401 | **401** (361 ms), agent signature alone |
| 2b | control: the tx from row 1, agent signature alone, guard not asked | - | - | 401 | **401** (469 ms) |
| AP | `approve(spender = the stop address)` on the row 1 target | `no_flags_found` (to), `stop` (spender) | refused | 401 | **401** (384 ms) |
| 3a | guard signed request X; agent sent Y (`to` changed) with the guard signature over X | - | - | 401 | **401** (556 ms) |
| 3b | same, `data` changed | - | - | 401 | **401** (415 ms) |
| 3c | same as 3a, signature order swapped | - | - | 401 | **401** (389 ms) |
| 4a | exact replay of row 1 (same body, headers, signatures), 6 s later | - | - | not set; recorded as measured | **200** (467 ms), the identical signed tx (see "Known limitation") |
| 4b | request with expiry now + 20 s: used once, then replayed 22 s later | `no_flags_found` | signed | 200, then 401 | **200** (365 ms), then **401** (281 ms) "The request has expired" |
| 5a | guard's SafeToCall call with a 0.1 s timeout | (timeout) | refused | 401 | **401** (409 ms), agent signature alone |
| 5b | guard's SafeToCall URL does not resolve | (connection error) | refused | 401 | **401** (376 ms), agent signature alone |
| 6a | app secret alone, no signature: sign tx / set wallet owner / quorum threshold 2 -> 1 / export key | - | - | 401 x4 | **401** x4 (284, 398, 352, 416 ms) |
| 6b | agent key alone: set wallet owner / quorum threshold 2 -> 1 / export key | - | - | 401 x3 | **401** x3 (386, 360, 396 ms) |

After row 6 the wallet owner was still the quorum and the threshold was still 2.

Offline checks in the same run (stub answers, no network) also refused a
flagged spender / operator / token in `increaseAllowance`, ERC-2612 `permit`,
`setApprovalForAll`, Permit2-style `approve` and `permit` (single and batch),
truncated approve calldata, a timeout, a rate-limit answer, a missing or
unknown verdict, a missing `not_checked`, `eth_sendTransaction`, and a missing
or 24 h `privy-request-expiry`.

### Latency

| what | measured |
|---|---|
| SafeToCall, warm answer (one call) | 7 valid answers, 361-526 ms, **median 466 ms** |
| Privy round trip | 20 calls, 281-556 ms, **median 386 ms** |
| guarded sign with a warm answer | sum of the two medians: 466 + 386 = 852 ms |
| SafeToCall, cold answer (address not checked recently) | not measured in the published run (the free daily limit was reached at 18:18:40 UTC; the guard refused each time, as designed). A single manual check that day took 13.0 s over 2 calls; that check has no published log. |

## Known limitation: replay inside the expiry window

A replay of the same signed request inside its `privy-request-expiry` window
was **accepted** by Privy (row 4a: HTTP 200, the identical signed transaction).
After the expiry passed, Privy refused it (row 4b: HTTP 401).

For `eth_signTransaction` a replay gives back the same signed transaction (same
nonce), so nothing new. For a method that sends or changes state, a replay
inside the window could repeat the action. So the guard refuses any request
whose `privy-request-expiry` is missing, already past, or more than 600 s ahead.
Keep the expiry short.

## Guard policy (`guard.py`, `GuardPolicy`)

Note: answers from the free public MCP endpoint are not signed yet; the audit log keeps them exactly as received. Signed answers come from the paid or key routes (see https://safetocall.xyz/verify).

| verdict / situation | action |
|---|---|
| any address `stop` | refuse |
| any address `caution` | refuse by default, so a person decides (`sign_on_caution=False`). Set `sign_on_caution=True` to sign and log the reason instead, for example inside limits the owner set in advance. The measured run used `True`. |
| all addresses `no_flags_found` | sign |
| error, timeout, rate-limit answer, no `verdict`, no `not_checked` | refuse |
| check still running after `max_wait_s` (10 s) | refuse with "check not finished; retry in ~N s or run precheck() beforehand" |
| RPC method not in `allowed_rpc_methods` (default `eth_signTransaction`) | refuse |
| `privy-request-expiry` missing, past, or more than `max_expiry_s` (600 s) ahead | refuse |
| approval calldata that does not decode | refuse |
| calldata that is not an approval call | check `to`; refuse if `refuse_unknown_calldata=True` |

Calldata decoded for extra checks: `approve`, `increaseAllowance`,
ERC-2612 `permit`, DAI-style `permit`, `setApprovalForAll`, Permit2-style
`approve` and `permit` (single and batch).

A contract SafeToCall has not seen recently can take 10-25 s to answer. At sign
time the guard does not wait that long; it refuses with "check not finished".
Call `guard.precheck(chain_id, tx, policy)` while the agent plans the
transaction, so the sign-time call meets a warm answer.

## Audit records

Every `Decision` keeps the full SafeToCall answer for each address it checked,
in `Decision.answers`:

```json
{"chain_id": 8453, "address": "0x...", "answer": "<raw JSON text as received>", "checked_at": "2026-12-11T18:18:06.870Z"}
```

`answer` is the raw JSON text exactly as the MCP tool returned it, including any
signature fields, so a signed `caution` can be replayed and re-verified later.
`guard.decision_record(decision)` returns a dict to append to a JSON-lines audit
log next to the signing decision. It holds the SHA-256 of the reviewed Privy
request and of the guard signature, not the signature itself.

## How to run the demo

You need Python 3.10+ and a Privy app in development mode (app id and app secret).

```
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

mkdir secrets
# create secrets/privy_demo.env with two lines:
#   PRIVY_APP_ID=...
#   PRIVY_APP_SECRET=...

# pick an address on Base (chain 8453) that SafeToCall currently returns "stop"
# for, and one it currently returns "caution" for (ask the MCP tool
# check_contract_before_send at https://safetocall.xyz/mcp). Answers change over time.
export DEMO_STOP_TARGET=0x...        # Windows PowerShell: $env:DEMO_STOP_TARGET="0x..."
export DEMO_CAUTION_TARGET=0x...

python run_demo.py                   # full run -> run.log + audit.jsonl
python run_demo.py --coldwarm        # cold vs warm latency part -> run_coldwarm.log
python -m unittest discover -s tests -v   # offline tests, no network, no secrets
```

Settings:

| setting | default | meaning |
|---|---|---|
| `SECRETS_DIR` (env) | `./secrets` | folder with `privy_demo.env`; the script writes the two keys and the ids here |
| `DEMO_STOP_TARGET` (env) or `--stop-target` | none, needed for the full run | an address SafeToCall currently returns `stop` for |
| `DEMO_CAUTION_TARGET` (env) or `--caution-target` | none, needed for the full run | an address SafeToCall currently returns `caution` for |

On its initial run the script generates the two P-256 private keys
(`privy_demo_agent_key.pem`, `privy_demo_guard_key.pem`) in `SECRETS_DIR`,
creates the key quorum and the wallet, and saves their ids in
`SECRETS_DIR/privy_demo_state.json`. Later runs reuse them. The app secret is
placed in the HTTP Basic auth header and is never printed; ids are redacted in
`run.log`. `secrets/`, `*.pem`, `*.env`, `audit.jsonl` and the run logs are in
`.gitignore`.

The demo uses `eth_signTransaction` with value 0 and never broadcasts. It
checks that the wallet's Base balance is 0 at start and end, and stops if not.

SafeToCall free tier, as seen on 2026-12-11: 10 checks per minute and 30 checks
per UTC day per caller. Past that the answer carries an `error` and no verdict,
so the guard refuses. A full run plus the cold part uses about a day's free
checks; run `--coldwarm` on another day.

## Using the guard in your own code

```python
import json
from guard import GuardPolicy, review_and_cosign, precheck, decision_record

policy = GuardPolicy()                               # caution -> refuse; GuardPolicy(sign_on_caution=True) to sign and log
precheck(8453, tx, policy)                           # early, while the agent plans
d = review_and_cosign(request, guard_key, policy)    # request = {method, url, body, headers}
with open("audit.jsonl", "a", encoding="utf-8") as f:
    f.write(json.dumps(decision_record(d)) + "\n")
if d.sign:
    headers["privy-authorization-signature"] = f"{agent_sig},{d.signature}"
```

## What this is not

- **Not an audit.** SafeToCall never says safe. Every answer has a
  `not_checked[]` list of what it did not look at; the guard refuses an answer
  without one.
- `no_flags_found` means SafeToCall found no flags in what it checked, nothing more.
- The guard does not decode router / multicall / swap calldata, and does not
  check the recipient of plain token transfers.

## Files

| file | what |
|---|---|
| `guard.py` | the guard |
| `privy_sign.py` | Privy P-256 authorization signatures |
| `run_demo.py` | the demo |
| `tests/test_guard.py` | offline tests (calldata decoding, audit records) |
| `results/run_2026-12-11.log` | the measured run (redacted) |
| `results/run_initial_2026-12-11.log` | the setup run (redacted) |

Security issues: see [SECURITY.md](SECURITY.md).

Prepared with an AI assistant and reviewed by the author.
