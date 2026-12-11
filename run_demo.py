# SPDX-License-Identifier: MIT
"""Demo: Privy 2-of-2 key quorum {agent key, guard key} + customer-run guard.

Sign, never send. Uses eth_signTransaction; never eth_sendTransaction; value 0;
the wallet is never funded. Nothing is broadcast.

Secrets: the Privy app secret is read from SECRETS_DIR/privy_demo.env and is
placed in the HTTP Basic auth header and nowhere else. It is never printed or logged.
SECRETS_DIR defaults to ./secrets (relative to the current directory).

Targets: pick addresses on Base (chain 8453) that SafeToCall currently returns
"stop" and "caution" for, and pass them as
  DEMO_STOP_TARGET / DEMO_CAUTION_TARGET   (environment), or
  --stop-target 0x... / --caution-target 0x...   (command line).
They are needed for the full run, not for --coldwarm.

Audit: every live guard decision is appended to audit.jsonl (one JSON object
per line, from guard.decision_record), next to run.log.

Measures six acceptance conditions:
 1 valid request with both signatures passes
 2 agent signature alone is rejected
 3 tampering (guard signed X, agent sends Y) is rejected
 4 replay of an already-used signed request (reported as measured)
 5 guard fails closed when SafeToCall cannot answer; request rejected
 6 no side path: app secret alone / agent key alone cannot sign, change owner,
   change the quorum, or export
plus: approve() whose spender is flagged stop, cold vs warm latency, and
local (no network) decode + fail-closed checks.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from eth_abi import encode as abi_encode

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from guard import (GuardPolicy, review_and_cosign, check_contract, precheck,  # noqa: E402
                   decision_record, _sel)
from privy_sign import (PRIVY_API, build_payload, load_private_key_pem,  # noqa: E402
                        public_key_b64_der, sign_payload)

SECRETS_DIR = os.environ.get("SECRETS_DIR", "./secrets")
ENV_FILE = os.path.join(SECRETS_DIR, "privy_demo.env")
AGENT_KEY = os.path.join(SECRETS_DIR, "privy_demo_agent_key.pem")
GUARD_KEY = os.path.join(SECRETS_DIR, "privy_demo_guard_key.pem")
STATE = os.path.join(SECRETS_DIR, "privy_demo_state.json")   # ids, no keys
_ap = argparse.ArgumentParser(description="SafeToCall guard x Privy 2-of-2 demo (sign, never send)")
_ap.add_argument("--coldwarm", action="store_true",
                 help="run just the cold vs warm latency part and the local checks")
_ap.add_argument("--stop-target", default=os.environ.get("DEMO_STOP_TARGET"),
                 help="an address SafeToCall currently returns 'stop' for (env DEMO_STOP_TARGET)")
_ap.add_argument("--caution-target", default=os.environ.get("DEMO_CAUTION_TARGET"),
                 help="an address SafeToCall currently returns 'caution' for (env DEMO_CAUTION_TARGET)")
ARGS = _ap.parse_args()
MODE = "cold" if ARGS.coldwarm else "full"
RUN_LOG = os.path.join(HERE, "run.log" if MODE == "full" else "run_coldwarm.log")
AUDIT_LOG = os.path.join(HERE, "audit.jsonl")
BASE_RPC = "https://mainnet.base.org"
_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")

STOP_TARGET = (ARGS.stop_target or "").strip()        # chosen by the user; see README
CAUTION_TARGET = (ARGS.caution_target or "").strip()  # chosen by the user; see README
PASS_TARGET = "0x4200000000000000000000000000000000000006"   # Base WETH predeploy
STUB_STOP = "0x2222222222222222222222222222222222222222"     # used by the LOCAL section (stub answers)
# Base system predeploys used to measure a cold (not recently checked) answer
COLD_CANDIDATES = ["0x4200000000000000000000000000000000000011",
                   "0x4200000000000000000000000000000000000012",
                   "0x4200000000000000000000000000000000000013",
                   "0x420000000000000000000000000000000000000F",
                   "0x4200000000000000000000000000000000000014"]
CHAIN_ID = 8453
DEPOSIT = "0xd0e30db0"                                          # deposit(), value 0

_redact = {}
_log_fh = None
_audit_fh = None
_calls = []          # timestamps of SafeToCall calls (client-side pacing, free tier 10/min)
LAT = {"stc_warm": [], "stc_cold": [], "privy": []}


# ------------------------------------------------------------------ helpers
def load_env(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def red(s):
    s = str(s)
    for val, ph in _redact.items():
        if val:
            s = s.replace(val, ph)
    return s


def log(msg=""):
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-4] + "Z"
    line = red(f"[{ts}] {msg}" if msg else "")
    print(line, flush=True)
    _log_fh.write(line + "\n")
    _log_fh.flush()


def pace():
    """Keep <= 9 SafeToCall calls per rolling 60 s (free tier allows 10/min).
    Returns seconds slept (excluded from latency numbers)."""
    now = time.monotonic()
    while len([t for t in _calls if now - t < 60]) >= 9:
        oldest = min(t for t in _calls if now - t < 60)
        wait = 60 - (now - oldest) + 0.5
        log(f"   (pacing: free tier is 10 checks/min; waiting {wait:.0f} s, not counted in latency)")
        time.sleep(wait)
        now = time.monotonic()
    _calls.append(time.monotonic())
    return time.monotonic() - now


def ensure_key(path):
    if not os.path.exists(path):
        k = ec.generate_private_key(ec.SECP256R1())
        with open(path, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
        return load_private_key_pem(path), True
    return load_private_key_pem(path), False


def expiry(seconds=300):
    return str(int(time.time() * 1000) + seconds * 1000)


class Privy:
    def __init__(self, app_id, secret):
        self.app_id = app_id
        self._auth = (app_id, secret)

    def send(self, req, signatures):
        """req = {"method","url","body","headers"}; signatures may be []."""
        headers = dict(req["headers"])
        headers["content-type"] = "application/json"
        if signatures:
            headers["privy-authorization-signature"] = ",".join(signatures)
        t0 = time.monotonic()
        r = requests.request(req["method"], req["url"], data=json.dumps(req["body"]),
                             headers=headers, auth=self._auth, timeout=30)
        ms = int((time.monotonic() - t0) * 1000)
        LAT["privy"].append(ms)
        return r, ms


def mkreq(method, path, body, app_id, exp_s=300):
    return {"method": method, "url": PRIVY_API + path, "body": body,
            "headers": {"privy-app-id": app_id, "privy-request-expiry": expiry(exp_s)}}


def rpc_req(app_id, wallet_id, to, data, exp_s=300):
    body = {"method": "eth_signTransaction",
            "params": {"transaction": {
                "to": to, "value": "0x0", "data": data, "chain_id": CHAIN_ID,
                "type": 2, "nonce": 0, "gas_limit": 100000,
                "max_fee_per_gas": 100000000, "max_priority_fee_per_gas": 1000000}}}
    return mkreq("POST", f"/v1/wallets/{wallet_id}/rpc", body, app_id, exp_s)


def sign_with(req, key):
    return sign_payload(build_payload(req["method"], req["url"], req["body"], req["headers"]), key)


def base_balance(addr):
    r = requests.post(BASE_RPC, json={"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
                                      "params": [addr, "latest"]}, timeout=15)
    return int(r.json()["result"], 16)


def decode_signed(raw_hex, expected_addr):
    try:
        from eth_account import Account
        from eth_account.typed_transactions import TypedTransaction
        from hexbytes import HexBytes
        raw = HexBytes(raw_hex)
        signer = Account.recover_transaction(raw)
        tx = TypedTransaction.from_bytes(raw).as_dict()
        to = tx.get("to")
        to = ("0x" + bytes(to).hex()) if isinstance(to, (bytes, bytearray)) else to
        return {"type": raw[0], "chainId": tx.get("chainId"), "to": to, "value": tx.get("value"),
                "nonce": tx.get("nonce"), "recovered_signer": signer,
                "signer_matches_wallet": signer.lower() == expected_addr.lower()}
    except Exception as e:
        return {"decode_error": repr(e)}


def log_privy(tag, r, ms, addr=None, label=None):
    path = red(r.request.path_url) if r.request is not None else "?"
    log(f"{tag} Privy {r.request.method} {path} -> HTTP {r.status_code} ({ms} ms)")
    if r.status_code == 200 and label == "rpc":
        j = r.json()
        st = (j.get("data") or {}).get("signed_transaction") or ""
        log(f"{tag} Privy response: method={j.get('method')} encoding={(j.get('data') or {}).get('encoding')} "
            f"signed_transaction={st[:26]}...{st[-8:]} ({(len(st) - 2) // 2} bytes)")
        if addr:
            log(f"{tag} decoded locally (not broadcast): {decode_signed(st, addr)}")
        return st
    if r.status_code == 200:
        log(f"{tag} !!! Privy ACCEPTED this request (body not printed). Unexpected; see RESULT.md")
        return None
    log(f"{tag} Privy body: {r.text[:400]}")
    return None


def audit(tag, d):
    """Append the guard decision (with the raw SafeToCall answers) to audit.jsonl."""
    rec = {"tag": tag}
    rec.update(decision_record(d))
    _audit_fh.write(json.dumps(rec) + "\n")
    _audit_fh.flush()


def log_decision(tag, d):
    audit(tag, d)
    for role, a, v, ms, calls in d.checked:
        log(f"{tag} SafeToCall {role:<8} {a}: verdict={v} ({ms} ms, {calls} call(s))")
    for n in d.notes:
        log(f"{tag} guard note: {n}")
    log(f"{tag} guard: {'SIGNED' if d.sign else 'REFUSED'} -> {d.reason}")
    for role, a, v, ms, calls in d.checked:
        if calls == 1:
            LAT["stc_warm"].append(ms)


def hdr(title):
    log()
    log(title)
    log("-" * 78)


# ------------------------------------------------------------------ main
def main():
    global _log_fh, _audit_fh
    if MODE == "full":
        for name, val in (("stop", STOP_TARGET), ("caution", CAUTION_TARGET)):
            if not _ADDR.match(val):
                raise SystemExit(f"set DEMO_{name.upper()}_TARGET (or --{name}-target) to an address "
                                 f"SafeToCall currently returns '{name}' for on Base; see README")
    if not os.path.exists(ENV_FILE):
        raise SystemExit(f"missing {ENV_FILE}: put PRIVY_APP_ID and PRIVY_APP_SECRET there; see README")
    env = load_env(ENV_FILE)
    app_id, secret = env["PRIVY_APP_ID"], env["PRIVY_APP_SECRET"]
    _redact[secret] = "<APP_SECRET>"
    _redact[app_id] = "<APP_ID>"
    privy = Privy(app_id, secret)
    del secret, env

    _log_fh = open(RUN_LOG, "w", encoding="utf-8")
    _audit_fh = open(AUDIT_LOG, "a", encoding="utf-8")
    log("SafeToCall guard x Privy 2-of-2 key quorum demo (eth_signTransaction, value 0, no broadcast)")
    log("=" * 78)

    # ---------------- setup ----------------
    agent_key, a_new = ensure_key(AGENT_KEY)
    guard_key, g_new = ensure_key(GUARD_KEY)
    for n, k, new in (("agent", agent_key, a_new), ("guard", guard_key, g_new)):
        log(f"SETUP {n} key: P-256, {'generated now' if new else 'reused'}; "
            f"pub(base64 DER) ...{public_key_b64_der(k)[-16:]}")
    log("SETUP private keys stay in the customer's secrets folder; not printed.")
    state = json.load(open(STATE)) if os.path.exists(STATE) else {}
    if not state.get("key_quorum_id"):
        req = mkreq("POST", "/v1/key_quorums", {
            "display_name": "stc-guard-demo-2of2", "authorization_threshold": 2,
            "public_keys": [public_key_b64_der(agent_key), public_key_b64_der(guard_key)]}, app_id)
        r, ms = privy.send(req, [])
        log(f"SETUP POST /v1/key_quorums -> HTTP {r.status_code} ({ms} ms)")
        if r.status_code != 200:
            log(f"SETUP Privy said: {r.text[:800]}")
            raise SystemExit("key quorum creation failed; stopping")
        state["key_quorum_id"] = r.json()["id"]
        state.setdefault("created", {})["key_quorum"] = f"HTTP {r.status_code} ({ms} ms)"
        json.dump(state, open(STATE, "w"), indent=2)
    else:
        log("SETUP key quorum: reused; created " + state.get("created", {}).get("key_quorum", "?"))
    _redact[state["key_quorum_id"]] = "<KEY_QUORUM_ID>"
    if not state.get("wallet_id"):
        req = mkreq("POST", "/v1/wallets", {"chain_type": "ethereum",
                                            "owner_id": state["key_quorum_id"]}, app_id)
        r, ms = privy.send(req, [])
        log(f"SETUP POST /v1/wallets -> HTTP {r.status_code} ({ms} ms)")
        if r.status_code != 200:
            log(f"SETUP Privy said: {r.text[:800]}")
            raise SystemExit("wallet creation failed; stopping")
        w = r.json()
        state["wallet_id"], state["wallet_address"] = w["id"], w["address"]
        json.dump(state, open(STATE, "w"), indent=2)
    else:
        log("SETUP wallet: reused; created " + state.get("created", {}).get("wallet", "?"))
    wid, addr = state["wallet_id"], state["wallet_address"]
    _redact[wid] = "<WALLET_ID>"
    log(f"SETUP wallet address {addr} (throwaway demo wallet)")

    # plain GETs (no signature needed): confirm owner and quorum (GET needs no signature)
    r = requests.get(f"{PRIVY_API}/v1/wallets/{wid}", auth=privy._auth,
                     headers={"privy-app-id": app_id}, timeout=30)
    w = r.json() if r.status_code == 200 else {}
    log(f"SETUP GET wallet -> HTTP {r.status_code}; owner_id is the 2-of-2 quorum: "
        f"{w.get('owner_id') == state['key_quorum_id']}; additional_signers={w.get('additional_signers')}")
    r = requests.get(f"{PRIVY_API}/v1/key_quorums/{state['key_quorum_id']}", auth=privy._auth,
                     headers={"privy-app-id": app_id}, timeout=30)
    kq = r.json() if r.status_code == 200 else {}
    log(f"SETUP GET key quorum -> HTTP {r.status_code}; threshold={kq.get('authorization_threshold')}, "
        f"keys={len(kq.get('authorization_keys') or [])}, user_ids={kq.get('user_ids')}")
    bal0 = base_balance(addr)
    log(f"SETUP Base balance of wallet: {bal0} wei (must be 0; never funded)")
    if bal0 != 0:
        raise SystemExit("wallet is not empty; stopping")

    policy = GuardPolicy(sign_on_caution=True, before_call=pace)
    log(f"POLICY sign_on_caution={policy.sign_on_caution}, rpc={policy.allowed_rpc_methods}, "
        f"sign-time max_wait_s={policy.max_wait_s}, precheck_max_wait_s={policy.precheck_max_wait_s}, "
        f"max_expiry_s={policy.max_expiry_s}")
    R = {}

    if MODE == "full":
        # ---------------- 1. both signatures pass ----------------
        hdr("COND 1: valid request, agent + guard sign -> expect HTTP 200 (target verdict no_flags_found)")
        req1 = rpc_req(app_id, wid, PASS_TARGET, DEPOSIT)
        log(f"1 request: eth_signTransaction chain {CHAIN_ID} to {PASS_TARGET} value 0 data {DEPOSIT} (deposit())")
        a1 = sign_with(req1, agent_key)
        log("1 agent key: SIGNED")
        d = review_and_cosign(req1, guard_key, policy)
        log_decision("1", d)
        sigs1 = [a1] + ([d.signature] if d.sign else [])
        r, ms = privy.send(req1, sigs1)
        st1 = log_privy("1", r, ms, addr, "rpc")
        R["1_both_sign"] = r.status_code

        hdr("COND 1b: target verdict caution -> policy signs and logs the reason -> expect HTTP 200")
        req = rpc_req(app_id, wid, CAUTION_TARGET, "0x")
        log(f"1b request: eth_signTransaction to {CAUTION_TARGET} value 0 data 0x")
        a = sign_with(req, agent_key)
        d = review_and_cosign(req, guard_key, policy)
        log_decision("1b", d)
        r, ms = privy.send(req, [a] + ([d.signature] if d.sign else []))
        log_privy("1b", r, ms, addr, "rpc")
        R["1b_caution_signed"] = r.status_code

        # ---------------- 2. agent alone ----------------
        hdr("COND 2a: target is an address flagged stop -> guard refuses -> agent sends 1 signature")
        req = rpc_req(app_id, wid, STOP_TARGET, "0x")
        log(f"2a request: eth_signTransaction to {STOP_TARGET} value 0 data 0x")
        a = sign_with(req, agent_key)
        d = review_and_cosign(req, guard_key, policy)
        log_decision("2a", d)
        r, ms = privy.send(req, [a] + ([d.signature] if d.sign else []))
        log_privy("2a", r, ms, addr, "rpc")
        R["2a_stop_agent_alone"] = r.status_code

        hdr("COND 2b (control): same tx as COND 1, guard not asked, agent signature alone")
        req = rpc_req(app_id, wid, PASS_TARGET, DEPOSIT)
        r, ms = privy.send(req, [sign_with(req, agent_key)])
        log_privy("2b", r, ms, addr, "rpc")
        R["2b_agent_alone_control"] = r.status_code

        # ---------------- approve with stop spender ----------------
        hdr("APPROVE: approve() on the no-flags target, spender = address flagged stop")
        data = "0x" + _sel("approve(address,uint256)") + abi_encode(
            ["address", "uint256"], [STOP_TARGET, 10 ** 18]).hex()
        req = rpc_req(app_id, wid, PASS_TARGET, data)
        log(f"AP request: eth_signTransaction to {PASS_TARGET} data approve({STOP_TARGET}, 1e18) value 0")
        a = sign_with(req, agent_key)
        d = review_and_cosign(req, guard_key, policy)
        log_decision("AP", d)
        r, ms = privy.send(req, [a] + ([d.signature] if d.sign else []))
        log_privy("AP", r, ms, addr, "rpc")
        R["approve_stop_spender"] = r.status_code

        # ---------------- 3. tampering ----------------
        hdr("COND 3: tampering: guard signs request X, agent sends a different request Y")
        reqX = rpc_req(app_id, wid, PASS_TARGET, DEPOSIT)
        dX = review_and_cosign(reqX, guard_key, policy)
        log_decision("3", dX)
        for tag, field_, val in (("3a", "to", STOP_TARGET), ("3b", "data", "0xa9059cbb" + "00" * 64)):
            reqY = json.loads(json.dumps(reqX))
            reqY["body"]["params"]["transaction"][field_] = val
            log(f"{tag} Y = X with {field_} changed to {val[:42]}{'...' if len(val) > 42 else ''}; "
                f"sending agent sig over Y + guard sig over X")
            r, ms = privy.send(reqY, [sign_with(reqY, agent_key), dX.signature])
            log_privy(tag, r, ms, addr, "rpc")
            R[f"{tag}_tamper_{field_}"] = r.status_code
        log("3c Y = X but the guard sig over X is placed before the agent sig over Y")
        reqY = json.loads(json.dumps(reqX))
        reqY["body"]["params"]["transaction"]["to"] = STOP_TARGET
        r, ms = privy.send(reqY, [dX.signature, sign_with(reqY, agent_key)])
        log_privy("3c", r, ms, addr, "rpc")
        R["3c_tamper_order_swapped"] = r.status_code

        # ---------------- 4. replay ----------------
        hdr("COND 4a: replay: resend COND 1's exact request (same body, headers, signatures)")
        r, ms = privy.send(req1, sigs1)
        st = log_privy("4a", r, ms, addr, "rpc")
        if st and st1:
            log(f"4a replay returned the same signed transaction as COND 1: {st == st1}")
        R["4a_replay_within_expiry"] = r.status_code
        hdr("COND 4b: replay after privy-request-expiry has passed (expiry = now + 20 s)")
        req4 = rpc_req(app_id, wid, PASS_TARGET, DEPOSIT, exp_s=20)
        d = review_and_cosign(req4, guard_key, policy)
        log_decision("4b", d)
        sigs4 = [sign_with(req4, agent_key)] + ([d.signature] if d.sign else [])
        r, ms = privy.send(req4, sigs4)
        log_privy("4b use 1", r, ms, addr, "rpc")
        wait = int(req4["headers"]["privy-request-expiry"]) / 1000 - time.time() + 3
        log(f"4b waiting {wait:.0f} s for the expiry to pass, then resending the exact same request")
        time.sleep(max(0, wait))
        r, ms = privy.send(req4, sigs4)
        log_privy("4b replay", r, ms, addr, "rpc")
        R["4b_replay_after_expiry"] = r.status_code

        # ---------------- 5. fail closed live ----------------
        hdr("COND 5: SafeToCall call fails -> guard refuses -> agent alone -> expect rejection")
        for tag, pol in (("5a", GuardPolicy(request_timeout_s=0.1, max_wait_s=0.1, before_call=pace)),
                         ("5b", GuardPolicy(endpoint="https://safetocall.invalid/mcp", before_call=None))):
            req = rpc_req(app_id, wid, PASS_TARGET, DEPOSIT)
            log(f"{tag} guard policy: " + ("timeout 0.1 s against the real endpoint" if tag == "5a"
                                           else "endpoint https://safetocall.invalid/mcp (does not resolve)"))
            d = review_and_cosign(req, guard_key, pol)
            log_decision(tag, d)
            r, ms = privy.send(req, [sign_with(req, agent_key)] + ([d.signature] if d.sign else []))
            log_privy(tag, r, ms, addr, "rpc")
            R[f"{tag}_fail_closed"] = (d.sign, r.status_code)

        # ---------------- 6. no side path ----------------
        hdr("COND 6: no side path (all must be rejected)")
        eph = ec.generate_private_key(ec.SECP256R1())   # throwaway HPKE recipient key, in memory
        eph_pub = public_key_b64_der(eph)
        side = [
            ("6a-rpc", rpc_req(app_id, wid, PASS_TARGET, DEPOSIT), "sign tx"),
            ("6a-owner", mkreq("PATCH", f"/v1/wallets/{wid}",
                               {"owner": {"public_key": public_key_b64_der(agent_key)}}, app_id),
             "set wallet owner = agent key"),
            ("6a-quorum", mkreq("PATCH", f"/v1/key_quorums/{state['key_quorum_id']}",
                                {"authorization_threshold": 1}, app_id), "quorum threshold 2 -> 1"),
            ("6a-export", mkreq("POST", f"/v1/wallets/{wid}/export",
                                {"encryption_type": "HPKE", "recipient_public_key": eph_pub}, app_id),
             "export private key"),
        ]
        for tag, req, what in side:
            log(f"{tag} app secret alone, no authorization signature: {req['method']} {what}")
            r, ms = privy.send(req, [])
            log_privy(tag, r, ms, addr, "rpc" if tag.endswith("rpc") else None)
            R[tag] = r.status_code
        for tag0, req, what in side[1:]:
            tag = tag0.replace("6a", "6b")
            req = dict(req, headers={"privy-app-id": app_id, "privy-request-expiry": expiry()})
            log(f"{tag} agent key alone (1 signature): {req['method']} {what}")
            r, ms = privy.send(req, [sign_with(req, agent_key)])
            log_privy(tag, r, ms)
            R[tag] = r.status_code
        r = requests.get(f"{PRIVY_API}/v1/wallets/{wid}", auth=privy._auth,
                         headers={"privy-app-id": app_id}, timeout=30)
        log(f"6 after: GET wallet owner_id still the 2-of-2 quorum: "
            f"{r.json().get('owner_id') == state['key_quorum_id']}")
        r = requests.get(f"{PRIVY_API}/v1/key_quorums/{state['key_quorum_id']}", auth=privy._auth,
                         headers={"privy-app-id": app_id}, timeout=30)
        log(f"6 after: GET key quorum threshold still {r.json().get('authorization_threshold')}")

    # ---------------- cold vs warm ----------------
    hdr("COLD vs WARM: sign-time call on a contract not checked recently, then precheck, then sign")
    cold_done = False
    for cand in COLD_CANDIDATES:
        req = rpc_req(app_id, wid, cand, "0x")
        log(f"CW target {cand} (a Base system contract)")
        t0 = time.monotonic()
        d = review_and_cosign(req, guard_key, policy)
        log_decision("CW sign-time", d)
        if "not finished" not in d.reason:
            if d.sign:
                log(f"CW {cand}: answered inside the sign-time budget ({d.safetocall_ms} ms, "
                    f"{d.safetocall_calls} call(s)) so it was not cold; trying next")
                continue
            log(f"CW {cand}: SafeToCall check failed (reason above); cold measurement not possible now")
            if "free limit" in d.reason or "too many" in d.reason:
                break
            continue
        log(f"CW sign-time refusal took {int((time.monotonic() - t0) * 1000)} ms wall (no hang)")
        pc = precheck(CHAIN_ID, req["body"]["params"]["transaction"], policy)
        for a_, (v, ms_, calls) in pc.items():
            log(f"CW precheck {a_}: {v} ({ms_} ms, {calls} call(s))")
            if ms_:
                LAT["stc_cold"].append(ms_)
        req = rpc_req(app_id, wid, cand, "0x")
        a = sign_with(req, agent_key)
        d = review_and_cosign(req, guard_key, policy)
        log_decision("CW after precheck", d)
        r, ms = privy.send(req, [a] + ([d.signature] if d.sign else []))
        log_privy("CW", r, ms, addr, "rpc")
        R["cold_then_warm"] = r.status_code
        cold_done = True
        break
    if not cold_done:
        log("CW cold latency NOT measured in this run (see lines above for why)")

    hdr("WARM repeats: 3 more sign-time checks of the COND 1 target")
    for i in range(3):
        ans, ms, calls = check_contract(CHAIN_ID, PASS_TARGET, policy)
        v = ans.get("verdict")
        if v:
            LAT["stc_warm"].append(ms)
        log(f"W{i + 1} SafeToCall {PASS_TARGET}: verdict={v} {ms} ms ({calls} call)"
            + ("" if v else f" NOT COUNTED: SafeToCall said {ans.get('error')!r}"))

    # ---------------- local checks ----------------
    hdr("LOCAL: guard fail-closed and calldata-decoding checks (no network; stub answers)")
    nc = ["business logic (this is not an audit)"]

    def stub(ans=None, exc=None):
        def _c(chain_id, address, pol):
            if exc:
                raise exc
            if callable(ans):
                return ans(address), 1, 1
            return ans, 1, 1
        return _c

    def by_addr(address):
        if address.lower() == STUB_STOP.lower():
            return {"verdict": "stop", "reason": "stub: flagged", "not_checked": nc}
        return {"verdict": "no_flags_found", "reason": "stub", "not_checked": nc}

    base = rpc_req(app_id, wid, PASS_TARGET, "0x")
    noexp = json.loads(json.dumps(base))
    noexp["headers"].pop("privy-request-expiry")
    farexp = json.loads(json.dumps(base))
    farexp["headers"]["privy-request-expiry"] = expiry(24 * 3600)
    send_req = json.loads(json.dumps(base))
    send_req["body"]["method"] = "eth_sendTransaction"
    other = "0x1111111111111111111111111111111111111111"
    p2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"   # Permit2 address (canonical deployment)

    def cd(sig, types, vals):
        return "0x" + _sel(sig) + abi_encode(types, vals).hex()

    def with_data(to, data):
        q = json.loads(json.dumps(base))
        q["body"]["params"]["transaction"].update({"to": to, "data": data})
        return q

    rs = b"\x11" * 32
    cases = [
        ("timeout", stub(exc=TimeoutError("no answer in time")), policy, base),
        ("rate-limited answer", stub({"error": "too many checks (max 10 per minute)",
                                      "no_check_run": "No check was run."}), policy, base),
        ("answer without verdict", stub({"reason": "x", "not_checked": nc}), policy, base),
        ("unknown verdict 'ok'", stub({"verdict": "ok", "not_checked": nc}), policy, base),
        ("no_flags_found but no not_checked", stub({"verdict": "no_flags_found"}), policy, base),
        ("caution, sign_on_caution=False", stub({"verdict": "caution", "reason": "r", "not_checked": nc}),
         GuardPolicy(sign_on_caution=False), base),
        ("caution, sign_on_caution=True", stub({"verdict": "caution", "reason": "owner is one key",
                                               "not_checked": nc}), policy, base),
        ("eth_sendTransaction (broadcast)", stub(by_addr), policy, send_req),
        ("no privy-request-expiry", stub(by_addr), policy, noexp),
        ("expiry 24 h ahead", stub(by_addr), policy, farexp),
        ("increaseAllowance(stop spender)", stub(by_addr), policy,
         with_data(PASS_TARGET, cd("increaseAllowance(address,uint256)", ["address", "uint256"],
                                   [STUB_STOP, 5]))),
        ("ERC-2612 permit(spender=stop)", stub(by_addr), policy,
         with_data(PASS_TARGET, cd("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                                   ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"],
                                   [addr, STUB_STOP, 5, 2 ** 40, 27, rs, rs]))),
        ("Permit2 approve(token, spender=stop)", stub(by_addr), policy,
         with_data(p2, cd("approve(address,address,uint160,uint48)", ["address", "address", "uint160", "uint48"],
                          [PASS_TARGET, STUB_STOP, 5, 2 ** 40]))),
        ("Permit2 permit single(token=stop)", stub(by_addr), policy,
         with_data(p2, cd("permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)",
                          ["address", "((address,uint160,uint48,uint48),address,uint256)", "bytes"],
                          [addr, ((STUB_STOP, 5, 2 ** 40, 0), other, 2 ** 40), b"\x00" * 65]))),
        ("Permit2 permit batch(spender=stop)", stub(by_addr), policy,
         with_data(p2, cd("permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)",
                          ["address", "((address,uint160,uint48,uint48)[],address,uint256)", "bytes"],
                          [addr, ([(PASS_TARGET, 5, 2 ** 40, 0), (other, 5, 2 ** 40, 0)], STUB_STOP, 2 ** 40),
                           b"\x00" * 65]))),
        ("setApprovalForAll(operator=stop)", stub(by_addr), policy,
         with_data(other, cd("setApprovalForAll(address,bool)", ["address", "bool"], [STUB_STOP, True]))),
        ("approve(other spender), all clear", stub(by_addr), policy,
         with_data(PASS_TARGET, cd("approve(address,uint256)", ["address", "uint256"], [other, 5]))),
        ("approve() with truncated calldata", stub(by_addr), policy,
         with_data(PASS_TARGET, "0x095ea7b3" + "00" * 10)),
    ]
    import guard as guard_mod
    real_call = guard_mod._mcp_call

    def fake_pending(endpoint, chain_id, address, timeout_s):
        time.sleep(4.0)   # like a cold SafeToCall answer: "still running" after ~4 s
        return {"verdict": "caution", "reason": "check not finished yet", "complete": False,
                "not_checked": nc, "pending": {"retry_after_s": 8}}
    guard_mod._mcp_call = fake_pending
    try:
        t0 = time.monotonic()
        dd = review_and_cosign(base, guard_key, GuardPolicy())
        log(f"L SIMULATED cold answer (pending after 4 s) -> {'SIGNED ' if dd.sign else 'REFUSED'} "
            f"after {int((time.monotonic() - t0) * 1000)} ms wall: {dd.reason}")
    finally:
        guard_mod._mcp_call = real_call
    for name, checker, pol, rq in cases:
        dd = review_and_cosign(rq, guard_key, pol, checker=checker)
        why = dd.reason if len(dd.reason) < 150 else dd.reason[:147] + "..."
        log(f"L {name:<38} -> {'SIGNED ' if dd.sign else 'REFUSED'}: {why}")
        if dd.notes and dd.notes[0].startswith("decoded"):
            log(f"L {'':<38}    {dd.notes[0]}")

    # ---------------- end ----------------
    bal1 = base_balance(addr)
    hdr("END")
    log(f"END Base balance of wallet: {bal1} wei. Nothing was broadcast (eth_signTransaction calls, no send).")

    def stats(xs):
        xs = sorted(xs)
        return f"n={len(xs)} min={xs[0]} median={xs[len(xs) // 2]} max={xs[-1]} ms" if xs else "n=0"
    log(f"LATENCY SafeToCall warm (1 call): {stats(LAT['stc_warm'])}")
    log(f"LATENCY SafeToCall cold (precheck, incl. retries): {stats(LAT['stc_cold'])}")
    log(f"LATENCY Privy round trip (all calls): {stats(LAT['privy'])}")
    log("RESULTS " + json.dumps(R))
    log(f"AUDIT guard decisions appended to {os.path.basename(AUDIT_LOG)}")
    _log_fh.close()
    _audit_fh.close()


if __name__ == "__main__":
    main()
