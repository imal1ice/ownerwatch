"""ERC-8241 (Protocol Control Disclosure) core records, as JSON, checked against chain state.

ERC-8241 standardises what a protocol declares about who controls it, and says plainly that it is
"disclosure, not truth": independent verification is still needed. This module is that verification for the
parts chain state can settle. `check` reads every declared component, node and power at one pinned block and
labels each record ok, mismatch or unverifiable; it then lists the control it observes on the declared
components that no power declares (completeness, scoped to the declared components), and names each timelock the
disclosure leans on without declaring it as a component, since who can schedule, execute and cancel on it is then
outside that completeness. `draft` writes a starting disclosure from chain state, timelocks included as components.
The JSON form of the records is documented in docs/erc-8241.md.
"""
from __future__ import annotations

import json
import re

from eth_abi import encode as abi_encode
from web3 import Web3

from . import __version__
from .probe import (AM_PUBLIC_ROLE, AM_ROLE_PREFIX, DIAMONDCUT_SELECTOR, DUMMY_ADDR, MULTISIG_KINDS, ROLES, STRANGER, UPGRADE_FNS,
                    ZERO, Prober, _sel, _word_addr)

NODE_TYPES = {"eoa": "EOA", "safe": "MULTISIG", "legacy-multisig": "MULTISIG", "timelock": "TIMELOCK", "legacy-timelock": "TIMELOCK",
              "proxy": "CONTRACT", "contract": "CONTRACT", "aragon-app": "CONTRACT", "access-manager": "CONTRACT"}
TIMELOCK_KINDS = ("timelock", "legacy-timelock")
# PowerKinds chain state can settle. Anything else is reported as unverifiable, never as ok.
VERIFIABLE = {"UPGRADE", "OWNERSHIP", "PENDING_OWNERSHIP", "ROLE", "NAMED", "WARD"}
# NAMED: an address a contract names through a getter of its own -- admin(), curator(), guardian(), dao() and the like.
# The power says which getter, and the check calls it. WARD: Maker-style auth, wards(address) == 1.
_GETTER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\(\)$")
# Edge kinds chain state can settle: who owns or upgrades a node, and what is attached to a multisig -- a module, which
# can execute from it without its signers, and a transaction guard, which can revert whatever they sign.
EDGE_KINDS = ("OWNER_OF", "UPGRADE_ADMIN_OF", "MODULE_OF", "GUARD_OF")
DIAMOND_CUT = ("diamondCut((address,uint8,bytes4[])[],address,bytes)", ["(address,uint8,bytes4[])[]", "address", "bytes"])
MAX_SIM_CANDIDATES = 25     # addresses a draft tries the upgrade from on a UUPS proxy: its owner and its role holders


def manifest_hash(d: dict) -> str:
    """keccak256 of the canonical JSON (sorted keys, no whitespace) with `protocol.manifestHash` left out."""
    body = json.loads(json.dumps(d))
    body.get("protocol", {}).pop("manifestHash", None)
    return "0x" + Web3.keccak(text=json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)).hex().removeprefix("0x")


def _a(x: str | None) -> str | None:
    return Web3.to_checksum_address(x) if x else None


def node_type(n) -> str:
    """The ERC-8241 node type of a probed address. A governor is told apart by how it answers, not by its kind: it is a
    contract or a proxy that names its voting delay, voting period and proposal threshold."""
    if n.voting_period is not None:
        return "GOVERNOR"
    return NODE_TYPES.get(n.kind, n.kind.upper())


def _governor_params(n) -> dict:
    return {"votingDelay": n.voting_delay, "votingPeriod": n.voting_period, "votingClock": n.voting_clock,
            "proposalThreshold": str(n.proposal_threshold)}      # a string: token amounts outgrow what JSON readers keep exact


def _delegates(code: bytes) -> bool:
    """Whether runtime code contains a DELEGATECALL instruction. PUSH data is skipped, and so is the compiler's
    metadata trailer, both of which can hold the same byte without it being an instruction."""
    if len(code) > 2:
        n = int.from_bytes(code[-2:], "big")       # Solidity appends CBOR metadata and then its length
        if 0 < n + 2 <= len(code) and code[-(n + 2)] in (0xA1, 0xA2, 0xA3, 0xA4):
            code = code[:-(n + 2)]
    i = 0
    while i < len(code):
        op = code[i]
        if op == 0xF4:
            return True
        i += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    return False


_RECORDS = (("components", "componentId", "component"), ("nodes", "nodeId", "node"), ("powers", "powerId", "power"), ("edges", "edgeId", "edge"))


def _content(d: dict) -> str:
    """What two versions are compared on: the canonical JSON without the nonce and the hash, which are about the
    version, not about what it says."""
    body = json.loads(json.dumps(d))
    body.pop("nonce", None)
    body.get("protocol", {}).pop("manifestHash", None)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def diff(old: dict, new: dict) -> dict:
    """What changed between two versions of a disclosure, and whether the nonce kept up. No chain is read.

    The rule: two different files must not share a nonce. If anything the file says has changed, the nonce has to be
    higher than before; it never goes down. Otherwise a reader holding "nonce 3, verified" cannot tell which nonce 3
    was verified. A narrower scope is called out on its own: it changes what "complete" covers without changing any
    declared control path, so an earlier check does not carry over."""
    changes: list[dict] = []
    for key, idk, label in _RECORDS:
        a, b = ({x[idk]: x for x in d.get(key, []) if idk in x} for d in (old, new))
        changes += [{"record": label, "id": i, "change": "added"} for i in sorted(b.keys() - a.keys())]
        changes += [{"record": label, "id": i, "change": "removed"} for i in sorted(a.keys() - b.keys())]
        for i in sorted(a.keys() & b.keys()):
            fields = sorted(k for k in set(a[i]) | set(b[i]) if a[i].get(k) != b[i].get(k))
            if fields:
                changes.append({"record": label, "id": i, "change": "changed", "fields": {k: [a[i].get(k), b[i].get(k)] for k in fields}})
    narrowed = False
    sa, sb = old.get("scope") or {}, new.get("scope") or {}
    for k in sorted(set(sa) | set(sb)):
        va, vb = sa.get(k) or [], sb.get(k) or []
        removed, added = [x for x in va if x not in vb], [x for x in vb if x not in va]
        if removed or added:
            changes.append({"record": "scope", "id": k, "change": "changed", "added": added, "removed": removed})
            narrowed = narrowed or (k == "components" and bool(removed)) or (k == "exclusions" and bool(added))
    pa, pb = ({k: v for k, v in (d.get("protocol") or {}).items() if k != "manifestHash"} for d in (old, new))
    fields = sorted(k for k in set(pa) | set(pb) if pa.get(k) != pb.get(k))
    if fields:
        changes.append({"record": "protocol", "id": "protocol", "change": "changed", "fields": {k: [pa.get(k), pb.get(k)] for k in fields}})
    if old.get("observedAtBlock") != new.get("observedAtBlock"):
        changes.append({"record": "protocol", "id": "observedAtBlock", "change": "changed",
                        "fields": {"observedAtBlock": [old.get("observedAtBlock"), new.get("observedAtBlock")]}})
    changed = _content(old) != _content(new)
    n0, n1 = old.get("nonce"), new.get("nonce")
    if not (isinstance(n0, int) and isinstance(n1, int)) or isinstance(n0, bool) or isinstance(n1, bool):
        rule, detail = "unverifiable", f"nonce is not a number in both versions ({n0!r} -> {n1!r})"
    elif n1 < n0:
        rule, detail = "violated", f"nonce went down ({n0} -> {n1})"
    elif changed and n1 == n0:
        rule, detail = "violated", f"the file changed and the nonce did not ({n0}): two different files share one nonce"
    elif changed:
        rule, detail = "ok", f"the file changed and the nonce increased ({n0} -> {n1})"
    else:
        rule, detail = "ok", "nothing the file says changed" + (f" (nonce {n0} -> {n1})" if n0 != n1 else f" (nonce {n0})")
    return {"previousNonce": n0, "nonce": n1, "contentChanged": changed, "nonceRule": rule, "detail": detail,
            "scopeNarrowed": narrowed, "changes": changes}


def next_version(d: dict, previous: dict) -> dict:
    """A fresh draft as the version after `previous`. If it says the same thing -- only the block it was read at moved --
    the previous file is returned untouched: nothing changed since that nonce. Otherwise the draft gets the next nonce."""
    same = lambda x: _content({**x, "observedAtBlock": None})     # noqa: E731
    if same(d) == same(previous):
        return previous
    prev = previous.get("nonce")
    out = {**d, "nonce": prev + 1 if isinstance(prev, int) and not isinstance(prev, bool) else d.get("nonce", 1)}
    out["protocol"] = {**out.get("protocol", {})}
    out["protocol"]["manifestHash"] = manifest_hash(out)
    return out


def render_diff(dd: dict) -> str:
    out = [f"ERC-8241 diff: nonce {dd['previousNonce']} -> {dd['nonce']}, {len(dd['changes'])} change" + ("" if len(dd["changes"]) == 1 else "s")]
    for c in dd["changes"]:
        if c["record"] == "scope":
            bits = [f"removed {', '.join(map(str, c['removed']))}" if c["removed"] else "", f"added {', '.join(map(str, c['added']))}" if c["added"] else ""]
            out.append(f"SCOPE    {c['id']}: " + "; ".join(b for b in bits if b))
        elif c["change"] == "changed":
            out.append(f"CHANGED  {c['record']} {c['id']}: " + "; ".join(f"{k} {a!r} -> {b!r}" for k, (a, b) in c["fields"].items()))
        else:
            out.append(f"{c['change'].upper():8} {c['record']} {c['id']}")
    if dd["scopeNarrowed"]:
        out.append("         the scope is narrower than before: what an earlier check called complete no longer covers the same ground")
    out.append(f"NONCE    {dd['nonceRule']}: {dd['detail']}")
    return "\n".join(out)


class Checker:
    def __init__(self, w3: Web3, block: int | None = None, roles_from_logs: bool = False,
                 logs_w3: Web3 | None = None, from_block: int | None = None):
        self.w3 = w3
        self.block = block if block is not None else w3.eth.block_number
        w3.eth.default_block = self.block          # every read below is at this one block
        self.prober = Prober(w3)
        self.results: list[dict] = []
        # replay RoleGranted/RoleRevoked up to the pinned block, so every role holder is found, not only those
        # among addresses someone already named
        self.roles_from_logs, self.logs_w3, self.from_block = roles_from_logs, logs_w3, from_block
        self._names: dict[str, dict[str, str]] = {}
        self._sims: dict[tuple[str, str], tuple[bool, str]] = {}

    @staticmethod
    def _owner(t) -> str | None:
        """Who holds a contract outright: owner(), or admin() on a Compound-style timelock, which has no owner() and
        gives its admin every call it has (queue, execute, cancel)."""
        return t.owner or (t.admin if t.kind == "legacy-timelock" else None)

    def _modules(self, t) -> list[str]:
        """Modules enabled on a node: a Safe's, or those of a Zodiac modifier (a Delay, say), which lists them the same way."""
        return t.safe_modules if t.kind == "safe" else ([] if t.kind == "eoa" else self.prober._safe_modules(t.address))

    def _explorer_note(self) -> str:
        """Said out loud when role holders did not come from a log replay: where they came from and what that can miss."""
        src = self.prober.role_source
        if not src:
            return ""
        return (f". Role holders of {len(src)} contract{'s' if len(src) != 1 else ''} were listed from an explorer's log index "
                f"({', '.join(sorted(set(src.values())))}) and each confirmed with hasRole at the pinned block, because the log "
                "endpoint serves ranges too narrow to replay; an index can miss a grant")

    def named_controllers(self, t) -> list[tuple[str, str]]:
        """(getter, address) for every controller a contract names through a getter of its own and the probe read:
        admin() or getAdmin() when it is not the upgrade admin or the owner, the named roles (curator(), guardian(),
        fundsHolder(), ...), dao() and emergency(), an Aragon app's kernel() and a Balancer-style getAuthorizer(). Left
        out of a disclosure, these are control nobody declared."""
        out = []
        taken = {t.proxy_admin, self._owner(t)}
        if t.admin and t.admin not in taken and t.admin != t.address:
            out.append((t.admin_getter, t.admin))
        out += [(label.split(" ")[0], a) for label, a in t.named.items()]
        out += [(g, a) for g, a in (("dao()", t.dao), ("emergency()", t.emergency), ("kernel()", t.kernel)) if a]
        if t.authorizer:      # a Balancer-style vault: the getter may name a wrapper, and it is the getter's own answer that is declared
            out.append(("getAuthorizer()", self.prober._addr(t.address, "getAuthorizer()")))
        return [(g, a) for g, a in out if a and a != t.address]

    @staticmethod
    def _unnamed(t) -> bool:
        """Upgradeable, with the authority in code no slot names: a UUPS proxy, a Diamond with no owner(), or a
        setTarget-style proxy whose swap is not held by its owner."""
        return bool(t.implementation or t.beacon or t.diamond) and not t.proxy_admin

    @staticmethod
    def _unnamed_why(t, record: str) -> str:
        if record == "component":
            if t.diamond:
                return "upgradeable (EIP-2535 Diamond), but its diamondCut gate is not readable from state"
            if t.upgrade_fn:
                return f"upgradeable through {t.upgrade_fn}, but who may call it is not readable from state"
            return "upgradeable, but its upgrade authority is not readable from state (UUPS)"
        if t.diamond:
            return "diamondCut gate is in the facet code (EIP-2535 Diamond), which no slot names"
        if t.upgrade_fn:
            return f"who may call {t.upgrade_fn} is in the proxy's code, which no slot names"
        return "upgrade authority is in the implementation's code (UUPS), which no slot names"

    def upgrade_sim(self, t, ctl: str) -> tuple[bool, str]:
        """Settle by simulation what no slot names. A no-op upgrade -- to the current implementation, or an empty
        diamondCut on a Diamond -- is run as an eth_call at the pinned block from `ctl` and from a stranger. `ctl`
        holds the upgrade only when the call succeeds from it and reverts from the stranger; anything else says why
        not, and is never read as proof. eth_call only: nothing is sent."""
        key = (t.address, ctl)
        if key in self._sims:
            return self._sims[key]
        p = self.prober
        if t.diamond:
            fa = p._call_args(t.address, "facetAddress(bytes4)", DIAMONDCUT_SELECTOR + bytes(28))
            fn, types, values = (*DIAMOND_CUT, [[], ZERO, b""]) if fa and _word_addr(fa) not in (None, ZERO) else (None, [], [])
        elif t.upgrade_fn:      # a setTarget-style proxy: one address argument, the new logic contract
            fn, types, values = t.upgrade_fn, ["address"], [DUMMY_ADDR]
        else:
            fn = next((f for f in UPGRADE_FNS if p._present(t, f)), None)
            types = UPGRADE_FNS.get(fn, [])
            values = [t.implementation, b""][:len(types)]
        if fn is None or (not t.diamond and not t.implementation):
            self._sims[key] = (False, "no upgrade function in the code to simulate")
            return self._sims[key]
        name, data = fn.split("(")[0], _sel(fn) + abi_encode(types, values)
        ok_ctl = p._try_call({"from": ctl, "to": t.address, "data": data}) is not None
        ok_stranger = p._try_call({"from": STRANGER, "to": t.address, "data": data}) is not None
        if ok_ctl and not ok_stranger:
            res = (True, f"{name} succeeds from it and reverts from a stranger (simulated at block {self.block})")
        elif ok_ctl:
            res = (False, f"{name} succeeds from a stranger too, so the caller is not the gate")
        elif ok_stranger:
            res = (False, f"{name} reverts from it but not from a stranger")
        else:
            res = (False, f"{name} reverts from it as it does from a stranger: it does not hold the upgrade, or state gates it")
        self._sims[key] = res
        return res

    def immutability(self, t, _depth: int = 0) -> tuple[str, str]:
        """Whether a component's code can be replaced, for a disclosure that asserts `immutable: true`.

        "mismatch" when the chain shows an upgrade vector: an ERC-1967 (or ZeppelinOS) implementation or admin slot, a
        beacon, an upgradeTo/upgradeToAndCall entry point in the code, a setTarget-style swap, a deprecate(address)
        redirect, or a diamondCut facet on a Diamond. "unverifiable" when the code delegates calls outside those patterns: an unrecognised proxy cannot be
        ruled out from here, so the claim is not confirmed. "ok" only when none of that is found. It is about the code,
        not about owners: an immutable contract can still have an owner who changes its settings."""
        p = self.prober
        vectors = []
        if t.implementation and not t.upgrade_fn:
            vectors.append(f"an implementation behind a proxy slot ({t.implementation})")
        if t.upgrade_fn:
            vectors.append(f"a logic contract swapped through {t.upgrade_fn}")
        if t.beacon:
            vectors.append(f"an upgrade beacon ({t.beacon})")
        if t.proxy_admin and not (t.implementation or t.beacon or t.diamond):
            vectors.append(f"an upgrade admin slot ({t.proxy_admin})")
        cut = None
        if t.diamond:
            cut = _word_addr(p._call_args(t.address, "facetAddress(bytes4)", DIAMONDCUT_SELECTOR + bytes(28)) or b"")
            if cut and cut != ZERO:
                vectors.append(f"a diamondCut facet ({cut})")
        fn = next((f for f in UPGRADE_FNS if p._present(t, f)), None)
        if fn:
            vectors.append(f"an upgrade entry point in the code ({fn})")
        # the oldest upgrade pattern of all: the code stays, and deprecate(address) makes it forward every call elsewhere
        if p._present(t, "deprecate(address)") and p._call(t.address, "upgradedAddress()") is not None:
            vectors.append("a redirect to another contract through deprecate(address)")
        if vectors:
            return "mismatch", "declared immutable, but the chain shows " + "; ".join(vectors)
        if t.clone_of and _depth < 3:      # an EIP-1167 clone runs a fixed target: it is as immutable as that target
            status, why = self.immutability(self._node(t.clone_of), _depth + 1)
            return status, (f"an EIP-1167 clone of {t.clone_of}, and no upgrade vector there either" if status == "ok"
                            else f"its EIP-1167 clone target {t.clone_of}: {why}")
        if not t.diamond and _delegates(p._code(t.address)):
            return "unverifiable", ("declared immutable: no known upgrade vector, but the code contains DELEGATECALL outside any "
                                    "recognised proxy pattern, so an upgrade path cannot be ruled out from chain state")
        return "ok", ("immutable: no implementation, admin or beacon slot, no upgrade entry point, no diamondCut facet"
                      + ("" if t.diamond else " and no delegatecall in the code"))

    def _role_names(self, addr: str) -> dict[str, str]:
        """Role name -> hash for one contract: the common roles, plus the contract's own bytes32 getters
        (POOL_ADMIN_ROLE() and the like) from its verified ABI."""
        if addr not in self._names:
            m = {k: "0x" + bytes(v).hex() for k, v in ROLES.items()}
            m.update({getter: h for h, getter in self.prober.role_names(addr).items()})
            self._names[addr] = m
        return self._names[addr]

    def _role_hash(self, addr: str, role: str) -> str:
        if role.startswith("0x") and len(role) == 66:
            return role.lower()
        return self._role_names(addr).get(role) or "0x" + bytes(Web3.keccak(text=role)).hex()

    def _role_label(self, addr: str, h: str) -> str:
        return {v: k for k, v in self._role_names(addr).items()}.get(h, h)

    def _am_of(self, t):
        """The AccessManager a contract answers to: itself, or its authority()."""
        if t.kind == "access-manager":
            return t
        return self._node(t.authority) if t.authority else None

    def observed_am_roles(self, t) -> dict[int, list[str]]:
        """AccessManager role id -> holders that reach this contract: every role on the manager itself; on a managed
        target, ADMIN_ROLE and the roles guarding its functions. An AccessManager cannot enumerate members, so
        only the log replay is complete."""
        m = self._am_of(t)
        if m is None:
            return {}
        if self.roles_from_logs and m.address not in self.prober.replayed:
            self.prober.role_history(m.address, self.from_block, self.logs_w3, to_block=self.block)
        return {r: [h for h, _ in holders] for r, holders in m.am_roles.items()
                if t is m or r == 0 or any(g.endswith(t.address) for g in m.am_gates.get(r, []))}

    @staticmethod
    def _am_role_id(role: str, target_is_manager: bool) -> int | None:
        if role.startswith(AM_ROLE_PREFIX):
            return int(role[len(AM_ROLE_PREFIX):])
        if target_is_manager:
            if role == "ADMIN_ROLE":
                return 0
            if role == "PUBLIC_ROLE":
                return AM_PUBLIC_ROLE
            if role.removeprefix("role ").isdigit():
                return int(role.removeprefix("role "))
        return None

    def observed_roles(self, t) -> dict[str, list[str]]:
        """Role hash -> holders at the pinned block. From the log replay when enabled (each holder confirmed
        with hasRole at the pinned block), else from the hasRole sweep over named addresses."""
        if self.roles_from_logs and self.prober._supports_access_control(t.address):
            out = {}
            for name, holders in self.prober.role_history(t.address, self.from_block, self.logs_w3, to_block=self.block).items():
                h = self._role_hash(t.address, name)
                held = [x for x in holders if self.prober._has_role(t.address, bytes.fromhex(h[2:]), x)]
                if held:
                    out[h] = held
            return out
        return {self._role_hash(t.address, name): hs for name, hs in t.roles.items()}

    def observed_wards(self, t) -> list[str]:
        """The wards of a Maker-style contract at the pinned block: every one, when logs are replayed (each confirmed
        with wards(address)); otherwise only the candidate the probe tests."""
        if self.roles_from_logs and t.has_wards and t.address not in self.prober.wards_replayed:
            self.prober.ward_history(t.address, self.from_block, self.logs_w3, to_block=self.block)
        return t.wards

    def _add(self, record: str, rid: str, status: str, detail: str, declared=None, observed=None) -> None:
        self.results.append({"record": record, "id": rid, "status": status, "detail": detail,
                             "declared": declared, "observed": observed})

    def _node(self, address: str):
        return self.prober.seen.get(address) or self.prober.probe(address)

    def _params(self, power: dict, ctl_addr: str | None, pid: str) -> None:
        """Raw execution parameters declared on a power, checked against its controller node."""
        if not ctl_addr:
            return
        c = self._node(ctl_addr)
        if "threshold" in power or "controllerCount" in power:
            if c.kind not in MULTISIG_KINDS:
                self._add("power", pid, "mismatch", f"declares a threshold, but the controller is {NODE_TYPES.get(c.kind, c.kind)}",
                          power.get("threshold"), None)
            else:
                for key, obs in (("threshold", c.safe_threshold), ("controllerCount", len(c.safe_owners))):
                    if key in power and power[key] != obs:
                        self._add("power", pid, "mismatch", f"{key} declared {power[key]}, on-chain {obs}", power[key], obs)
        if "delay" in power:
            obs = c.delay if c.kind in TIMELOCK_KINDS else 0
            if power["delay"] != obs:
                self._add("power", pid, "mismatch", f"delay declared {power['delay']}s, on-chain {obs}s", power["delay"], obs)

    def check(self, d: dict, previous: dict | None = None) -> dict:
        nodes = {n["nodeId"]: n for n in d.get("nodes", [])}
        comps = {c["componentId"]: c for c in d.get("components", [])}
        bound = lambda nid: _a(nodes.get(nid, {}).get("address"))    # noqa: E731
        declared_hash = d.get("protocol", {}).get("manifestHash")
        if declared_hash:
            ok = declared_hash.lower() == manifest_hash(d)
            self._add("protocol", "manifestHash", "ok" if ok else "mismatch",
                      "manifest hash matches this file" if ok else "manifest hash does not match this file", declared_hash, manifest_hash(d))
        changes = diff(previous, d) if previous is not None else None
        if changes is not None:      # the version before this one: the nonce has to have kept up with what changed
            self._add("protocol", "nonce", {"ok": "ok", "violated": "mismatch"}.get(changes["nonceRule"], "unverifiable"),
                      changes["detail"], changes["previousNonce"], changes["nonce"])
        chain = d.get("protocol", {}).get("chainId")
        if chain is not None and chain != self.w3.eth.chain_id:
            self._add("protocol", "chainId", "mismatch", f"declared chain {chain}, RPC is chain {self.w3.eth.chain_id}", chain, self.w3.eth.chain_id)

        for nid, n in nodes.items():
            if not n.get("address"):
                self._add("node", nid, "unverifiable", "no address binding")
                continue
            obs = self._node(_a(n["address"]))
            t_obs = node_type(obs)
            problems = []
            declared_t = (n.get("type") or "").upper()
            # a governor is a contract too, so a file that calls one CONTRACT is not wrong. The other way round is a claim:
            # GOVERNOR on something that does not answer like one is not confirmed, and no longer passes as ok
            unconfirmed_governor = declared_t == "GOVERNOR" and t_obs == "CONTRACT"
            if declared_t and declared_t != t_obs and not unconfirmed_governor and not (declared_t == "CONTRACT" and t_obs == "GOVERNOR"):
                problems.append(f"declared {n['type']}, on-chain {t_obs}")
            observed = {"threshold": obs.safe_threshold, "controllerCount": len(obs.safe_owners) if obs.kind in MULTISIG_KINDS else None,
                        "delay": obs.delay if obs.kind in TIMELOCK_KINDS else None,
                        **(_governor_params(obs) if t_obs == "GOVERNOR" else {})}
            for key, val in observed.items():
                if key in n and n[key] != val:
                    problems.append(f"{key} declared {n[key]}, on-chain {val}")
            if "controllers" in n:
                # the signer set, when a disclosure carries it: a swap that keeps the count changes no number
                if obs.kind not in MULTISIG_KINDS:
                    problems.append(f"declares controllers, but the node is {t_obs}")
                else:
                    declared, onchain = {_a(x) for x in n["controllers"]}, set(obs.safe_owners)
                    if declared != onchain:
                        problems.append("controllers differ: " + "; ".join(
                            f"{what} {', '.join(sorted(xs))}" for what, xs in (("on-chain, not declared:", onchain - declared),
                                                                           ("declared, not on-chain:", declared - onchain)) if xs))
                    observed["controllers"] = sorted(onchain, key=str.lower)
            if unconfirmed_governor and not problems:
                self._add("node", nid, "unverifiable", f"declared GOVERNOR, but {n['address']} does not answer votingDelay(), votingPeriod() "
                          "and proposalThreshold(): not confirmed as a governor", {"type": n.get("type")}, {"type": t_obs})
                continue
            self._add("node", nid, "mismatch" if problems else "ok", "; ".join(problems) or f"{t_obs} at {n['address']}",
                      {k: n.get(k) for k in ("type", *observed) if k in n}, {"type": t_obs, **{k: v for k, v in observed.items() if v is not None}})

        for cid, c in comps.items():
            addr = _a(c["address"])
            obs = self._node(addr)
            if obs.kind == "eoa":
                self._add("component", cid, "mismatch", "an EIP-7702 account, not a contract" if obs.delegate else "no code at the address",
                          c["address"], None)
                continue
            upgradeable = bool(obs.implementation or obs.beacon or obs.diamond)
            problems = []
            if "upgradeable" in c and c["upgradeable"] != upgradeable:
                problems.append(f"upgradeable declared {c['upgradeable']}, on-chain {upgradeable}")
            if c.get("implementation") and _a(c["implementation"]) != obs.implementation:
                problems.append(f"implementation declared {c['implementation']}, on-chain {obs.implementation}")
            immutable_note = None
            if c.get("immutable") is True:      # a positive claim, tested instead of inferred from the absence of an upgrade power
                if c.get("upgradeable") is True:
                    problems.append("declared both immutable and upgradeable")
                status, why = self.immutability(obs)
                if status == "mismatch":
                    problems.append(why)
                else:
                    immutable_note = (status, why)
            if "facets" in c:      # a Diamond's code is a set of addresses, not one implementation
                declared_f, onchain_f = {_a(x) for x in c["facets"]}, set(obs.facets)
                if declared_f != onchain_f:
                    problems.append("facets differ: " + "; ".join(
                        f"{what} {', '.join(sorted(xs))}" for what, xs in (("on-chain, not declared:", onchain_f - declared_f),
                                                                       ("declared, not on-chain:", declared_f - onchain_f)) if xs))
            if c.get("adminNodeId") and upgradeable and obs.proxy_admin and bound(c["adminNodeId"]) != obs.proxy_admin:
                problems.append(f"admin declared {c['adminNodeId']} ({bound(c['adminNodeId'])}), on-chain upgrade admin {obs.proxy_admin}")
            # a UUPS proxy (or a Diamond's diamondCut) keeps its upgrade authority in code, which no slot names: it is
            # settled only by simulating the upgrade from a controller the disclosure declares
            unnamed = self._unnamed(obs)
            simulated = unnamed and any(self.upgrade_sim(obs, bound(p.get("controllerNodeId")))[0] for p in d.get("powers", [])
                                        if p.get("kind", "").upper() == "UPGRADE" and p.get("target") == cid
                                        and p.get("enabled") is not False and bound(p.get("controllerNodeId")))
            unnamed_msg = self._unnamed_why(obs, "component")
            ok_msg = ("address, upgradeability and implementation match; the upgrade authority is in code and was settled by simulation"
                      if simulated else "address, upgradeability and admin match")
            if immutable_note and not problems:
                unverifiable = (unnamed and not simulated) or immutable_note[0] == "unverifiable"
                self._add("component", cid, "unverifiable" if unverifiable else "ok",
                          immutable_note[1] if immutable_note[0] == "unverifiable" or not unnamed else unnamed_msg,
                          {k: c.get(k) for k in ("upgradeable", "implementation", "adminNodeId", "immutable")},
                          {"upgradeable": upgradeable, "implementation": obs.implementation, "upgradeAdmin": obs.proxy_admin})
                continue
            self._add("component", cid, "mismatch" if problems else ("unverifiable" if unnamed and not simulated else "ok"),
                      "; ".join(problems) or (unnamed_msg if unnamed and not simulated else ok_msg),
                      {k: c.get(k) for k in ("upgradeable", "implementation", "adminNodeId")},
                      {"upgradeable": upgradeable, "implementation": obs.implementation, "upgradeAdmin": obs.proxy_admin})

        candidates = sorted({a for a in [bound(n) for n in nodes] if a}
                            | {x for c in comps.values() for x in (self._owner(self._node(_a(c["address"]))),
                                                                    self._node(_a(c["address"])).proxy_admin) if x})
        for a in candidates:
            self._node(a)
        self.prober.check_roles(candidates)

        declared_keys = set()
        for p in d.get("powers", []):
            pid, kind = p["powerId"], p.get("kind", "").upper()
            comp = comps.get(p.get("target"))
            ctl = bound(p.get("controllerNodeId"))
            if p.get("enabled") is False:
                self._add("power", pid, "unverifiable", "declared disabled")
                continue
            if kind not in VERIFIABLE or not comp:
                self._add("power", pid, "unverifiable",
                          f"{kind or 'no kind'} is not settled by chain state (ownerwatch {__version__}; a file drafted by a newer "
                          "version can use kinds this one does not know)" if comp else "target is not a declared component")
                continue
            target = self._node(_a(comp["address"]))
            param_problem = None
            if not ctl:     # nothing to compare: "ok" here would vouch for a controller nobody can identify
                self._add("power", pid, "unverifiable", f"controller {p.get('controllerNodeId')} has no address binding")
                continue
            if kind == "UPGRADE":
                upgradeable = bool(target.implementation or target.beacon or target.diamond)
                if self._unnamed(target):
                    proven, why = self.upgrade_sim(target, ctl)
                    if not proven:
                        self._add("power", pid, "unverifiable", f"{self._unnamed_why(target, 'power')}; simulated from {ctl}: {why}")
                        continue
                    declared_keys.add(("UPGRADE", target.address, None, ctl))
                    n_before = len(self.results)
                    self._params(p, ctl, pid)
                    if len(self.results) == n_before:
                        self._add("power", pid, "ok", f"UPGRADE over {p['target']} held by {p.get('controllerNodeId')}: {why}", ctl, ctl)
                    continue
                obs, key = target.proxy_admin, ("UPGRADE", target.address, None)
                ok = ctl == obs if upgradeable else False
            elif kind == "OWNERSHIP":
                obs, key = self._owner(target), ("OWNERSHIP", target.address, None)
                ok = ctl == obs
            elif kind == "PENDING_OWNERSHIP":     # a two-step transfer in flight: this account can take ownership by accepting
                obs, key = target.pending_owner, ("PENDING_OWNERSHIP", target.address, None)
                ok = ctl == obs
            elif kind == "NAMED":                 # the contract names this controller itself: call the getter the power gives
                getter = str(p.get("getter") or "")
                if not _GETTER.match(getter):
                    self._add("power", pid, "unverifiable", "a NAMED power needs a getter such as admin() or curator()")
                    continue
                obs, key = self.prober._addr(target.address, getter), ("NAMED", target.address, getter)
                ok = ctl == obs
            elif kind == "WARD":                  # Maker-style auth: wards(address) is 1 for an authorised caller
                r = self.prober._call_args(target.address, "wards(address)", bytes(12) + bytes.fromhex(ctl[2:]))
                obs, key = bool(r and int.from_bytes(r[:32], "big") == 1), ("WARD", target.address, None)
                ok = obs is True
            else:
                role = p.get("role") or "DEFAULT_ADMIN_ROLE"
                manager = self._am_of(target)
                rid = self._am_role_id(role, target.kind == "access-manager")
                if manager is not None and rid is not None:
                    res = self.prober._am_has_role(manager.address, [(rid, ctl)])[0]
                    obs, key = bool(res and res[0]), ("ROLE", target.address, f"{AM_ROLE_PREFIX}{rid}")
                    # an AccessManager delays each member's calls by its own amount: the same role can be instant for one
                    # holder and a week away for another
                    if obs and "executionDelay" in p and p["executionDelay"] != res[1]:
                        param_problem = (f"executionDelay declared {p['executionDelay']}s, on-chain {res[1]}s", p["executionDelay"], res[1])
                elif target.kind == "access-manager":
                    self._add("power", pid, "unverifiable", f"role {role} is not an AccessManager role id")
                    continue
                else:
                    h = p.get("roleHash") or self._role_hash(target.address, role)
                    key = ("ROLE", target.address, h)
                    obs = self.prober._has_role(target.address, bytes.fromhex(h[2:]), ctl)
                    named = p.get("roleHash") or role.startswith("0x") or role in self._role_names(target.address)
                    if obs is not True and not named:
                        # only a guess at the hash from the name, with no ABI to confirm it: a miss proves nothing
                        declared_keys.add(key + (ctl,))
                        self._add("power", pid, "unverifiable", f"role {role} could not be resolved to a hash: add roleHash")
                        continue
                ok = obs is True
            declared_keys.add(key + (ctl,))
            n_before = len(self.results)
            self._params(p, ctl, pid)
            if ok and param_problem:
                self._add("power", pid, "mismatch", *param_problem)
            if ok and len(self.results) == n_before:
                self._add("power", pid, "ok", f"{kind} over {p['target']} held by {p.get('controllerNodeId')}", ctl, obs)
            elif not ok:
                self._add("power", pid, "mismatch", f"{kind} over {p['target']}: declared {p.get('controllerNodeId')} ({ctl}), on-chain {obs}", ctl, obs)

        for e in d.get("edges", []):
            eid, kind = e["edgeId"], e.get("kind", "").upper()
            src, dst = bound(e.get("from")), bound(e.get("to"))
            if kind not in EDGE_KINDS or not src or not dst:
                self._add("edge", eid, "unverifiable", f"{kind or 'no kind'} between nodes without address bindings is not settled by chain state"
                          if kind in EDGE_KINDS else f"{kind or 'no kind'} is not settled by chain state")
                continue
            t = self._node(dst)
            if kind == "MODULE_OF":      # enabled on a Safe, or on a Zodiac modifier that keeps the same module list
                enabled = src in self._modules(t)
                self._add("edge", eid, "ok" if enabled else "mismatch",
                          f"{e['from']} {kind} {e['to']}" + ("" if enabled else ": not an enabled module on-chain"), src, src if enabled else None)
                continue
            obs = self._owner(t) if kind == "OWNER_OF" else t.safe_guard if kind == "GUARD_OF" else t.proxy_admin
            self._add("edge", eid, "ok" if obs == src else "mismatch",
                      f"{e['from']} {kind} {e['to']}" + ("" if obs == src else f": on-chain {obs}"), src, obs)

        undisclosed = []
        for cid, c in comps.items():
            t = self._node(_a(c["address"]))
            seen = []
            if t.implementation or t.beacon or t.diamond:
                seen.append(("UPGRADE", None, t.proxy_admin))
            if self._owner(t):
                seen.append(("OWNERSHIP", None, self._owner(t)))
            if t.pending_owner:
                seen.append(("PENDING_OWNERSHIP", None, t.pending_owner))
            seen += [("NAMED", getter, a) for getter, a in self.named_controllers(t)]
            seen += [("WARD", None, w) for w in self.observed_wards(t)]
            for h, holders in self.observed_roles(t).items():
                seen += [("ROLE", h, x) for x in holders]
            for rid, holders in self.observed_am_roles(t).items():
                seen += [("ROLE", f"{AM_ROLE_PREFIX}{rid}", x) for x in holders]
            for kind, role, holder in seen:
                if holder and (kind, t.address, role, holder) not in declared_keys:
                    undisclosed.append({"component": cid, "kind": kind, "role": self._role_label(t.address, role) if role else None,
                                        "holder": holder,
                                        "holderType": "ANYONE" if holder == ZERO else node_type(self._node(holder))})
        # A timelock the disclosure leans on but does not declare as a component: its delay is checked on the node, yet
        # who can schedule, execute and cancel on it is outside the completeness above. The file can check clean while one
        # key holds all three, so each such timelock is named here with what the chain shows on it.
        out_of_scope = []
        comp_addrs = {_a(c["address"]) for c in comps.values()}
        for nid, n in nodes.items():
            addr = bound(nid)
            if not addr or addr in comp_addrs:
                continue
            t = self._node(addr)
            if t.kind not in TIMELOCK_KINDS:
                continue
            holders = [{"role": self._role_label(t.address, h), "holder": x, "holderType": "ANYONE" if x == ZERO else node_type(self._node(x))}
                       for h, hs in self.observed_roles(t).items() for x in hs]
            if self._owner(t):
                holders.append({"role": "admin()" if t.kind == "legacy-timelock" else "owner()", "holder": self._owner(t),
                                "holderType": node_type(self._node(self._owner(t)))})
            out_of_scope.append({"node": nid, "address": addr, "type": "TIMELOCK", "delay": t.delay, "observed": holders,
                                 "complete": bool(self.roles_from_logs) or not self.prober._supports_access_control(addr)})
        # A multisig's threshold says how many signers must agree. A module enabled on it executes without them, and a
        # transaction guard can revert whatever they sign: both change what "5 of 9" is worth, and neither shows in the
        # node's numbers. A Safe whose modules or guard no MODULE_OF / GUARD_OF edge declares is named here too.
        edges_to: dict[tuple[str, str], set[str]] = {}
        for e in d.get("edges", []):
            if bound(e.get("from")) and bound(e.get("to")):
                edges_to.setdefault((e.get("kind", "").upper(), bound(e["to"])), set()).add(bound(e["from"]))
        for nid, n in nodes.items():
            addr = bound(nid)
            t = self._node(addr) if addr else None
            if t is None or t.kind != "safe":
                continue
            missing = [{"role": "module", "holder": m, "holderType": node_type(self._node(m))}
                       for m in t.safe_modules if m not in edges_to.get(("MODULE_OF", addr), set())]
            if t.safe_guard and t.safe_guard not in edges_to.get(("GUARD_OF", addr), set()):
                missing.append({"role": "guard", "holder": t.safe_guard, "holderType": node_type(self._node(t.safe_guard))})
            if missing:
                out_of_scope.append({"node": nid, "address": addr, "type": "MULTISIG", "threshold": t.safe_threshold,
                                     "controllerCount": len(t.safe_owners), "observed": missing, "complete": True})
        block = self.w3.eth.get_block(self.block)
        summary = {s: sum(1 for r in self.results if r["status"] == s) for s in ("ok", "mismatch", "unverifiable")}
        summary["undisclosed"] = len(undisclosed)
        summary["outOfScope"] = len(out_of_scope)
        return {"block": self.block, "blockHash": "0x" + bytes(block["hash"]).hex(), "chainId": self.w3.eth.chain_id,
                "nonce": d.get("nonce"), "summary": summary, "results": self.results, "undisclosed": undisclosed,
                "outOfScope": out_of_scope, **({"changes": changes} if changes is not None else {}),
                "scope": ("completeness is checked over the declared components only, for upgrade admins, owner(), a pending owner, "
                          "controllers named by getter (admin(), curator(), guardian(), dao(), ...), every "
                          "AccessControl role holder replayed from RoleGranted/RoleRevoked logs and every Maker-style ward "
                          "replayed from rely / deny logs, up to the pinned block"
                          if self.roles_from_logs else
                          "completeness is checked over the declared components only, for upgrade admins, owner(), a pending owner, "
                          "controllers named by getter (admin(), curator(), guardian(), dao(), ...) and the "
                          "roles ownerwatch tests (" + ", ".join(ROLES) + ") held by addresses the disclosure or the chain "
                          "names; of Maker-style wards, only Sky's pause proxy is tested; replay logs for every role holder "
                          "and every ward") + self._explorer_note()}


def draft(w3: Web3, addresses: list[str], name: str, block: int | None = None, roles_from_logs: bool = False,
          logs_w3: Web3 | None = None, from_block: int | None = None, expand_timelocks: bool = True,
          signers: bool = False, assert_immutable: bool = False) -> dict:
    """A starting disclosure from chain state: one component per address, one node per controller, the powers seen.

    A timelock that controls a component becomes a component itself (unless expand_timelocks is off), with whoever
    can schedule, execute and cancel on it declared as powers. Left as a bare node, a timelock shows its delay and
    nothing else: the disclosure would check clean while a single key held every role on it. With `signers`, each
    multisig node also lists its signer addresses (`controllers`), which the check then holds to the chain."""
    ck = Checker(w3, block, roles_from_logs, logs_w3, from_block)
    p = ck.prober
    roots = [p.probe(a) for a in addresses]
    p.check_roles(list(p.seen.keys()))
    nodes, comps, powers = {}, [], []

    def nid(addr: str) -> str:
        if addr == ZERO:    # a role granted to the zero address is open to every caller (an open EXECUTOR_ROLE)
            nodes.setdefault("anyone", {"nodeId": "anyone", "type": "EOA", "address": ZERO,
                                        "description": "the zero address: a role granted to it is open to every caller"})
            return "anyone"
        n = p.seen.get(addr) or p.probe(addr)
        key = f"{node_type(n).lower()}-{addr[2:].lower()}"   # whole address: vanity prefixes collide
        if key not in nodes:
            nodes[key] = {"nodeId": key, "type": node_type(n), "address": addr}
            if n.voting_period is not None:
                nodes[key].update(_governor_params(n))
            if n.kind in MULTISIG_KINDS:
                nodes[key].update(threshold=n.safe_threshold, controllerCount=len(n.safe_owners))
                if signers:
                    nodes[key]["controllers"] = sorted(n.safe_owners, key=str.lower)
            if n.kind in TIMELOCK_KINDS:
                nodes[key]["delay"] = n.delay
        return key

    def add_component(r) -> None:
        cid = f"component-{r.address[2:].lower()}"
        up = bool(r.implementation or r.beacon or r.diamond)
        comp = {"componentId": cid, "address": r.address, "nodeId": nid(r.address), "type": "contract", "upgradeable": up}
        if r.implementation:
            comp["implementation"] = r.implementation
        if up and r.proxy_admin:
            comp["adminNodeId"] = nid(r.proxy_admin)
            powers.append({"powerId": f"upgrade-{cid}", "kind": "UPGRADE", "enabled": True, "target": cid,
                           "controllerNodeId": nid(r.proxy_admin)})
        if r.diamond and r.facets:
            comp["facets"] = sorted(r.facets, key=str.lower)
        if assert_immutable and ck.immutability(r)[0] == "ok":
            comp["immutable"] = True       # only where the check itself would confirm it
        owner = ck._owner(r)
        if owner:
            powers.append({"powerId": f"ownership-{cid}", "kind": "OWNERSHIP", "enabled": True, "target": cid,
                           "controllerNodeId": nid(owner)})
        for getter, a in ck.named_controllers(r):      # whoever the contract names through a getter of its own
            powers.append({"powerId": f"{getter[:-2].lower()}-{cid}", "kind": "NAMED", "getter": getter, "enabled": True, "target": cid,
                           "controllerNodeId": nid(a)})
        for w in ck.observed_wards(r):                  # Maker-style auth: every ward, when the logs are replayed
            powers.append({"powerId": f"ward-{cid}-{w[2:].lower()}", "kind": "WARD", "enabled": True, "target": cid,
                           "controllerNodeId": nid(w)})
        if r.pending_owner:     # named as the next owner and able to accept: control with a date attached
            powers.append({"powerId": f"pending-ownership-{cid}", "kind": "PENDING_OWNERSHIP", "enabled": True, "target": cid,
                           "controllerNodeId": nid(r.pending_owner)})
        # everyone the chain names on this contract: tried below as the upgrader when no slot names one. That includes
        # one hop through a contract it names -- a role registry whose owner is the only account allowed to upgrade
        holders_seen: list[str] = [x for x in (owner, r.admin, *r.wards) if x and x != r.address]
        for named in r.named.values():
            reg = p.seen.get(named)
            holders_seen += [x for x in (named, reg.owner if reg else None, reg.admin if reg else None) if x and x != r.address]
        for rh, holders in ck.observed_roles(r).items():
            role = ck._role_label(r.address, rh)
            for h in holders:
                holders_seen.append(h)
                # the hash travels with the name, so the check does not depend on a verified ABI being reachable later
                powers.append({"powerId": f"{role.lower()[:24]}-{cid}-{h[2:].lower()}", "kind": "ROLE", "role": role, "roleHash": rh,
                               "enabled": True, "target": cid, "controllerNodeId": nid(h)})
        am_holders = ck.observed_am_roles(r)       # replays the manager's role logs first, which fills in its members
        am = ck._am_of(r)
        am_delay = {(rid, h): dl for rid, hs in am.am_roles.items() for h, dl in hs} if am is not None else {}
        for rid, holders in am_holders.items():
            for h in holders:
                p.seen.get(h) or p.probe(h)
                powers.append({"powerId": f"{AM_ROLE_PREFIX}{rid}-{cid}-{h[2:].lower()}", "kind": "ROLE", "role": f"{AM_ROLE_PREFIX}{rid}",
                               "enabled": True, "target": cid, "controllerNodeId": nid(h),
                               # the delay the manager puts on this holder's calls; it belongs to the pair, not to the role
                               **({"executionDelay": am_delay[(rid, h)]} if (rid, h) in am_delay else {})})
        if ck._unnamed(r):
            # UUPS (or a Diamond with no owner()): no slot names who upgrades, so try it from the owner and every role
            # holder, and declare the ones a simulated upgrade succeeds from
            proven = [h for h in dict.fromkeys(holders_seen[:MAX_SIM_CANDIDATES]) if h != ZERO and ck.upgrade_sim(r, h)[0]]
            for h in proven:
                powers.append({"powerId": f"upgrade-{cid}" if len(proven) == 1 else f"upgrade-{cid}-{h[2:].lower()}",
                               "kind": "UPGRADE", "enabled": True, "target": cid, "controllerNodeId": nid(h)})
            if len(proven) == 1:
                comp["adminNodeId"] = nid(proven[0])
        comps.append(comp)

    for r in roots:
        add_component(r)
    # the chain above the direct controllers, as edges: who owns or upgrades each controller, up to a few hops
    edges, walked = [], set()

    def walk(frontier: list[str]) -> None:
        for _ in range(4):
            nxt = []
            for addr in frontier:
                if addr in walked or addr == ZERO:
                    continue
                walked.add(addr)
                n = p.seen.get(addr) or p.probe(addr)
                for kind, ctl in (("OWNER_OF", ck._owner(n)), ("UPGRADE_ADMIN_OF", n.proxy_admin if (n.implementation or n.beacon or n.diamond) else None)):
                    if not ctl or ctl == addr:
                        continue
                    p.seen.get(ctl) or p.probe(ctl)
                    known = any(v["address"] == ctl for v in nodes.values())
                    src, dst = nid(ctl), nid(addr)
                    eid = f"{kind.lower()}-{src}-{dst}"
                    if not any(e["edgeId"] == eid for e in edges):
                        edges.append({"edgeId": eid, "kind": kind, "from": src, "to": dst, "direct": True})
                    if not known:
                        nxt.append(ctl)
            frontier = nxt
            if not frontier:
                break

    walk([n["address"] for n in nodes.values()])
    if expand_timelocks:
        # every timelock in the graph becomes a component, so its own roles fall inside the completeness check; a holder
        # found this way can sit behind another timelock, hence the loop
        done = {c["address"] for c in comps}
        for _ in range(4):
            todo = [n["address"] for n in nodes.values() if n["address"] not in done and n["type"] == "TIMELOCK"]
            if not todo:
                break
            for addr in todo:
                done.add(addr)
                add_component(p.seen[addr])
            walk([n["address"] for n in nodes.values()])
    # what is attached to each multisig: its modules (and theirs: a Delay modifier's queuers) and its transaction guard
    attached: set[str] = set()
    for _ in range(4):
        todo = [n["address"] for n in nodes.values() if n["address"] not in attached and n["address"] != ZERO]
        if not todo:
            break
        for addr in todo:
            attached.add(addr)
            t = p.seen.get(addr) or p.probe(addr)
            for kind, srcs in (("MODULE_OF", ck._modules(t)), ("GUARD_OF", [t.safe_guard] if t.kind == "safe" and t.safe_guard else [])):
                for src in srcs:
                    a, b = nid(src), nid(addr)
                    edges.append({"edgeId": f"{kind.lower()}-{a}-{b}", "kind": kind, "from": a, "to": b, "direct": True})
        walk([n["address"] for n in nodes.values()])
    for pw in powers:
        n = nodes[pw["controllerNodeId"]]
        for k in ("threshold", "controllerCount", "delay"):
            if k in n:
                pw[k] = n[k]
    assumptions = []
    if p.wards_replayed:  # how the ward lists were built, and the one case that method cannot see
        assumptions.append(f"Wards of {', '.join(sorted(p.wards_replayed))} were listed by replaying rely / deny logs and each confirmed "
                           f"with wards(address) at block {ck.block}; a ward set in a constructor that logged nothing would be missed.")
    if p.role_source:     # where the role holders came from, when it was not a log replay
        assumptions.append(f"Role holders of {', '.join(sorted(p.role_source))} were listed from an explorer's log index "
                           f"({', '.join(sorted(set(p.role_source.values())))}) and each confirmed with hasRole at block {ck.block}; "
                           "an index can miss a grant.")
    d = {"standard": "ERC-8241", "standardVersion": "core-draft",
         "protocol": {"name": name, "chainId": w3.eth.chain_id},
         "nonce": 1, "observedAtBlock": ck.block,
         "scope": {"components": [c["componentId"] for c in comps], "assets": [], "exclusions": [], "assumptions": assumptions},
         "nodes": list(nodes.values()), "components": comps, "powers": powers, "edges": edges}
    d["protocol"]["manifestHash"] = manifest_hash(d)
    return d


def render(report: dict) -> str:
    s = report["summary"]
    out = [f"ERC-8241 check at block {report['block']} ({report['blockHash'][:12]}…), chain {report['chainId']}, nonce {report['nonce']}",
           f"ok {s['ok']} · mismatch {s['mismatch']} · unverifiable {s['unverifiable']} · undisclosed {s['undisclosed']}"
           + (f" · out of scope {s['outOfScope']}" if s.get("outOfScope") else ""), ""]
    for r in report["results"]:
        if r["status"] != "ok":
            out.append(f"{r['status'].upper():12} {r['record']} {r['id']}: {r['detail']}")
    for u in report["undisclosed"]:
        role = f" {u['role']}" if u["role"] else ""
        out.append(f"UNDISCLOSED  {u['kind']}{role} over {u['component']} held by {u['holder']} ({u['holderType']})")
    for o in report.get("outOfScope", []):
        seen = "; ".join(f"{h['role']} {'anyone' if h['holderType'] == 'ANYONE' else h['holder'] + ' (' + h['holderType'] + ')'}"
                         for h in o["observed"]) or "no holder read"
        if o["type"] == "MULTISIG":
            out.append(f"OUT OF SCOPE multisig {o['address']} ({o['threshold']} of {o['controllerCount']}) has a module or guard this "
                       f"disclosure does not declare: a module executes without the signers, a guard can revert what they sign. On-chain: {seen}")
            continue
        out.append(f"OUT OF SCOPE timelock {o['address']} (delay {o['delay']}s) is a node, not a declared component: who can schedule, "
                   f"execute and cancel on it is not part of this disclosure. On-chain: {seen}"
                   + ("" if o["complete"] else " (named addresses only; replay role logs for every holder)"))
    kinds = {o["type"] for o in report.get("outOfScope", [])}
    if "TIMELOCK" in kinds:
        out.append("             declare each timelock as a component to bring it into the completeness check (`disclosure draft` does)")
    if "MULTISIG" in kinds:
        out.append("             declare each module with a MODULE_OF edge and the guard with GUARD_OF (`disclosure draft` does)")
    if report.get("changes"):
        out += ["", "Since the previous version:", render_diff(report["changes"])]
    out += ["", report["scope"]]
    return "\n".join(out)
