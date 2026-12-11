# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Shahar Avraham
"""Customer-run guard for a Privy 2-of-2 key quorum.

The wallet is owned by a quorum {agent key, guard key}, threshold 2.
The agent builds and signs a Privy request. Before the guard adds the second
signature it asks SafeToCall (public; it reads and never writes) about every
address the exact request body touches: the `to` address, plus the spender
(and token) of approve / increaseAllowance / permit / setApprovalForAll /
Permit2 approve+permit calldata.

  any address "stop"          -> refuse (no signature)
  any address "caution"       -> refuse by default; sign and log the reason only if sign_on_caution=True
  all "no_flags_found"        -> sign
  error / timeout / rate limit / no verdict / no not_checked /
  check not finished in time  -> refuse ("fail closed")

The guard also refuses requests without a short privy-request-expiry, so its
signature cannot be replayed for long.

For contracts SafeToCall has not seen recently the initial answer can take
~10-25 s. The guard does not hang at sign time: it refuses with
"check not finished, retry". Call precheck() before building the transaction
so the sign-time call meets a warm answer.

The guard key never leaves the customer's machine. SafeToCall never sees it,
never signs, and never sends anything.

Audit: every Decision keeps the full SafeToCall answer for each address it
checked (Decision.answers), as the raw JSON text received from the MCP tool,
including any signature fields. decision_record(decision) returns a dict a
caller can append to a JSON-lines audit log next to the signing decision, so a
signed caution (or any other verdict) can be replayed and re-verified later.
"""
import datetime as _dt
import hashlib
import json
import re
import time
from dataclasses import dataclass, field

import requests
from eth_abi import decode as abi_decode
from eth_utils import keccak

from privy_sign import build_payload, canonical_json, sign_payload

SAFETOCALL_MCP = "https://safetocall.xyz/mcp"
VERDICTS = {"no_flags_found", "caution", "stop"}
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
RPC_URL_RE = re.compile(r"^https://api\.privy\.io/v1/wallets/[A-Za-z0-9]+/rpc$")


@dataclass
class GuardPolicy:
    sign_on_caution: bool = False                # default: refuse caution (a person decides); set True to sign and log
    allowed_rpc_methods: tuple = ("eth_signTransaction",)
    request_timeout_s: float = 10.0              # one HTTP call to SafeToCall
    max_wait_s: float = 10.0                     # sign time: total budget, then refuse
    precheck_max_wait_s: float = 45.0            # precheck(): may wait for a cold check
    max_expiry_s: int = 600                      # privy-request-expiry must be <= now + this
    refuse_unknown_calldata: bool = False        # True: refuse calldata we cannot decode
    endpoint: str = SAFETOCALL_MCP
    before_call: object = None                   # optional hook (e.g. client-side pacing)


@dataclass
class Decision:
    sign: bool
    signature: str | None
    verdict: str | None                          # worst verdict over checked addresses
    reason: str
    checked: list = field(default_factory=list)  # [(role, address, verdict, ms, calls)]
    not_checked_count: int = 0
    safetocall_ms: int = 0
    safetocall_calls: int = 0
    notes: list = field(default_factory=list)
    # One entry per distinct address for which SafeToCall returned an answer:
    #   {"chain_id": int, "address": str, "answer": str, "checked_at": str}
    # "answer" is the raw JSON text exactly as received from the MCP tool
    # (signature fields included, if present); "checked_at" is UTC ISO-8601.
    answers: list = field(default_factory=list)
    # SHA-256 (hex) of the canonical Privy payload of the reviewed request,
    # set once the request shape was accepted; binds the answers to the request.
    request_sha256: str | None = None


class SafeToCallAnswer(dict):
    """The parsed answer (a dict, used as before) plus .raw: the exact JSON
    text the MCP tool returned."""
    raw: str | None = None


def _utc_now_iso():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def decision_record(decision: "Decision") -> dict:
    """A JSON-serialisable record of a Decision for an audit log (one JSON
    object per line). It holds the raw SafeToCall answers, not the guard key.
    The guard signature itself is not stored (just its SHA-256), so the log
    cannot be used to resend the request."""
    d = decision
    return {
        "recorded_at": _utc_now_iso(),
        "sign": d.sign,
        "verdict": d.verdict,
        "reason": d.reason,
        "request_sha256": d.request_sha256,
        "signature_sha256": (hashlib.sha256(d.signature.encode()).hexdigest()
                             if d.signature else None),
        "checked": [{"role": r, "address": a, "verdict": v, "ms": ms, "calls": c}
                    for r, a, v, ms, c in d.checked],
        "not_checked_count": d.not_checked_count,
        "safetocall_ms": d.safetocall_ms,
        "safetocall_calls": d.safetocall_calls,
        "notes": list(d.notes),
        "answers": [dict(x) for x in d.answers],
    }


class CheckNotFinished(Exception):
    def __init__(self, address, retry_after_s):
        super().__init__(f"check not finished for {address}; retry in ~{retry_after_s:.0f} s "
                         f"or run precheck() beforehand")
        self.retry_after_s = retry_after_s


# ---------------------------------------------------------------- calldata
def _sel(sig):
    return keccak(text=sig)[:4].hex()


# selector -> (name, abi types, extractor(decoded) -> [(role, address)])
APPROVAL_CALLS = {
    _sel("approve(address,uint256)"):
        ("approve", ["address", "uint256"], lambda d: [("spender", d[0])]),
    _sel("increaseAllowance(address,uint256)"):
        ("increaseAllowance", ["address", "uint256"], lambda d: [("spender", d[0])]),
    _sel("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"):
        ("permit (ERC-2612)", ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"],
         lambda d: [("spender", d[1])]),
    _sel("permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32)"):
        ("permit (DAI-style)", ["address", "address", "uint256", "uint256", "bool", "uint8", "bytes32", "bytes32"],
         lambda d: [("spender", d[1])]),
    _sel("setApprovalForAll(address,bool)"):
        ("setApprovalForAll", ["address", "bool"], lambda d: [("operator", d[0])]),
    _sel("approve(address,address,uint160,uint48)"):
        ("Permit2 approve", ["address", "address", "uint160", "uint48"],
         lambda d: [("token", d[0]), ("spender", d[1])]),
    _sel("permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)"):
        ("Permit2 permit (single)", ["address", "((address,uint160,uint48,uint48),address,uint256)", "bytes"],
         lambda d: [("token", d[1][0][0]), ("spender", d[1][1])]),
    _sel("permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)"):
        ("Permit2 permit (batch)", ["address", "((address,uint160,uint48,uint48)[],address,uint256)", "bytes"],
         lambda d: [("token", x[0]) for x in d[1][0]] + [("spender", d[1][1])]),
}


def addresses_to_check(tx: dict):
    """Returns ([(role, address)], note). Raises ValueError if calldata with a
    known approval selector cannot be decoded (the guard then refuses)."""
    out = [("to", tx["to"])]
    data = (tx.get("data") or "0x").lower()
    if data in ("0x", ""):
        return out, "no calldata"
    sel = data[2:10]
    if sel not in APPROVAL_CALLS:
        return out, f"calldata selector 0x{sel} is not an approval call; `to` checked"
    name, types, extract = APPROVAL_CALLS[sel]
    try:
        decoded = abi_decode(types, bytes.fromhex(data[10:]))
        extra = extract(decoded)
    except Exception as e:
        raise ValueError(f"{name} calldata did not decode: {e}") from e
    for role, a in extra:
        out.append((role, a))
    return out, f"decoded {name}: " + ", ".join(f"{r}={a}" for r, a in extra)


# ---------------------------------------------------------------- SafeToCall
def _mcp_call(endpoint, chain_id, address, timeout_s):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "check_contract_before_send",
                       "arguments": {"chain_id": chain_id, "address": address}}}
    r = requests.post(endpoint, json=body, timeout=timeout_s, headers={
        "content-type": "application/json",
        "accept": "application/json, text/event-stream"})
    r.raise_for_status()
    text = r.text
    if "text/event-stream" in r.headers.get("content-type", ""):
        data = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        text = data[-1] if data else ""
    msg = json.loads(text)
    if "error" in msg:
        raise RuntimeError(f"MCP error: {msg['error']}")
    raw = msg["result"]["content"][0]["text"]
    ans = json.loads(raw)
    if isinstance(ans, dict):
        ans = SafeToCallAnswer(ans)
        ans.raw = raw
    return ans


def check_contract(chain_id: int, address: str, policy: GuardPolicy, max_wait_s=None):
    """Ask SafeToCall; retry while it says the check is still running, within
    max_wait_s. Returns (answer, elapsed_ms, calls). Raises CheckNotFinished,
    TimeoutError or any network/JSON error. Time spent in policy.before_call
    (client-side pacing) is not counted."""
    budget = policy.max_wait_s if max_wait_s is None else max_wait_s
    t0, paused, calls = time.monotonic(), 0.0, 0
    while True:
        if policy.before_call:
            paused += policy.before_call() or 0.0
        left = budget - (time.monotonic() - t0 - paused)
        if left <= 0:
            raise TimeoutError("SafeToCall gave no answer within the time budget")
        calls += 1
        ans = _mcp_call(policy.endpoint, chain_id, address, min(policy.request_timeout_s, left))
        elapsed = time.monotonic() - t0 - paused
        pending = ans.get("pending") or ans.get("complete") is False
        if not pending:
            return ans, int(elapsed * 1000), calls
        wait = float((ans.get("pending") or {}).get("retry_after_s", 3))
        if elapsed + wait >= budget:
            raise CheckNotFinished(address, wait)
        time.sleep(wait)


def precheck(chain_id: int, tx_or_addresses, policy: GuardPolicy):
    """Agent-side warm-up, run before building/signing. Waits up to
    policy.precheck_max_wait_s per address.
    Returns {address: (verdict or error text, ms, calls)}."""
    if isinstance(tx_or_addresses, dict):
        addrs = [a for _, a in addresses_to_check(tx_or_addresses)[0]]
    else:
        addrs = list(tx_or_addresses)
    out = {}
    for a in dict.fromkeys(x.lower() for x in addrs):
        try:
            ans, ms, calls = check_contract(chain_id, a, policy, policy.precheck_max_wait_s)
            out[a] = (ans.get("verdict") or f"error: {ans.get('error')}", ms, calls)
        except Exception as e:
            out[a] = (f"error: {type(e).__name__}: {e}", None, None)
    return out


# ---------------------------------------------------------------- the guard
def review_and_cosign(request: dict, guard_key, policy: GuardPolicy,
                      checker=check_contract) -> Decision:
    """request = {"method", "url", "body", "headers"} exactly as it will be
    sent to Privy. Returns a Decision; .signature is None unless allowed."""
    # 1. Refuse any request shape we do not understand.
    try:
        if request["method"].upper() != "POST" or not RPC_URL_RE.match(request["url"]):
            return Decision(False, None, None, "refused: not a Privy wallet RPC request")
        body = request["body"]
        if body.get("method") not in policy.allowed_rpc_methods:
            return Decision(False, None, None,
                            f"refused: rpc method {body.get('method')!r} not allowed by policy")
        exp = request["headers"].get("privy-request-expiry")
        now_ms = int(time.time() * 1000)
        if exp is None or not (now_ms < int(exp) <= now_ms + policy.max_expiry_s * 1000):
            return Decision(False, None, None, "refused: privy-request-expiry missing, "
                            f"past, or more than {policy.max_expiry_s} s ahead")
        tx = body["params"]["transaction"]
        to, chain_id = tx.get("to"), int(tx.get("chain_id"))
        if not isinstance(to, str) or not ADDR_RE.match(to):
            return Decision(False, None, None, "refused: transaction has no valid 'to'")
        targets, cd_note = addresses_to_check(tx)
    except (KeyError, TypeError, ValueError) as e:
        return Decision(False, None, None, f"refused: malformed request ({e})")

    d = Decision(False, None, None, "")
    try:
        d.request_sha256 = hashlib.sha256(canonical_json(build_payload(
            request["method"], request["url"], request["body"], request["headers"]))).hexdigest()
    except (TypeError, ValueError):
        d.request_sha256 = None   # unchanged behaviour: step 4 handles it as before
    d.notes.append(cd_note)
    if "not an approval call" in cd_note and policy.refuse_unknown_calldata:
        d.reason = "refused: calldata not decoded and refuse_unknown_calldata=True"
        return d

    # 2. Ask SafeToCall about every address in the signed body.
    rank = {"no_flags_found": 0, "caution": 1, "stop": 2}
    worst = "no_flags_found"
    seen = {}
    for role, addr in targets:
        key = addr.lower()
        if key in seen:
            d.checked.append((role, addr, seen[key], 0, 0))
            continue
        try:
            ans, ms, calls = checker(chain_id, addr, policy)
        except CheckNotFinished as e:
            d.reason = f"refused (fail closed): {role} {e}"
            return d
        except Exception as e:  # network error, timeout, bad JSON, MCP error
            msg = f"{type(e).__name__}: {e}"
            d.reason = f"refused (fail closed): {role} check failed: " + (
                msg if len(msg) < 120 else msg[:117] + "...")
            return d
        d.safetocall_ms += ms
        d.safetocall_calls += calls
        raw = getattr(ans, "raw", None)
        if raw is None:   # e.g. a custom checker that returns a plain dict
            try:
                raw = json.dumps(ans)
            except (TypeError, ValueError):
                raw = repr(ans)
        d.answers.append({"chain_id": chain_id, "address": addr, "answer": raw,
                          "checked_at": _utc_now_iso()})
        verdict = ans.get("verdict") if isinstance(ans, dict) else None
        not_checked = ans.get("not_checked") if isinstance(ans, dict) else None
        if verdict not in VERDICTS:
            err = ans.get("error") if isinstance(ans, dict) else None
            d.reason = (f"refused (fail closed): {role} answer has no verdict"
                        + (f" (SafeToCall said: {err})" if err else f" (got {verdict!r})"))
            return d
        if not isinstance(not_checked, list) or not not_checked:
            d.reason = f"refused (fail closed): {role} answer has no not_checked list"
            return d
        seen[key] = verdict
        d.checked.append((role, addr, verdict, ms, calls))
        d.not_checked_count += len(not_checked)
        if rank[verdict] > rank[worst]:
            worst = verdict
        if verdict == "caution":
            d.notes.append(f"CAUTION on {role} {addr}: {ans.get('reason')}")
        if verdict == "stop":
            d.verdict = "stop"
            d.reason = f"refused: {role} {addr} verdict stop ({ans.get('reason')})"
            return d
    d.verdict = worst

    # 3. Policy.
    if worst == "caution":
        if not policy.sign_on_caution:
            d.reason = "refused: verdict caution and sign_on_caution=False"
            return d
        d.notes.append("caution logged above; signing per policy sign_on_caution=True")

    # 4. Co-sign the exact request.
    payload = build_payload(request["method"], request["url"], request["body"], request["headers"])
    d.signature = sign_payload(payload, guard_key)
    d.sign = True
    d.reason = f"signed: worst verdict {worst} over {len(seen)} address(es)"
    return d
