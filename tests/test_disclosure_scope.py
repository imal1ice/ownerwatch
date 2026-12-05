"""What a disclosure can pass without saying, found by a field test of 0.16.0: a timelock left as a bare node, an older
multisig read as a plain contract, a proxy that swaps its logic through setTarget(), a UUPS upgrade no slot names, and
a role whose constant has no getter."""
import json
import shutil

import pytest
from web3 import Web3

from ownerwatch.cli import main
from ownerwatch.disclosure import Checker, draft, manifest_hash, render
from ownerwatch.probe import Prober, describe, suggest_config
from tests.test_foundry import _forge, _generate, _test_for
from tests.test_watcher import _deploy, anvil, artifacts  # noqa: F401  (fixtures)

pytestmark = pytest.mark.skipif(shutil.which("anvil") is None, reason="foundry not installed")

PROPOSER, EXECUTOR, CANCELLER = (Web3.keccak(text=n) for n in ("PROPOSER_ROLE", "EXECUTOR_ROLE", "CANCELLER_ROLE"))
REPLAY = dict(roles_from_logs=True, from_block=0)


@pytest.fixture(autouse=True)
def _read_latest(anvil):  # noqa: F811
    """A Checker pins the shared provider to the block it read; each test starts from the latest block again."""
    anvil.eth.default_block = "latest"


def _send(w3, fn, sender=None):
    w3.eth.wait_for_transaction_receipt(fn.transact({"from": sender or w3.eth.accounts[0]}))


@pytest.fixture
def timelocked(anvil, artifacts):  # noqa: F811
    """A contract owned by a timelock on which one key (accounts[5]) is the only proposer, executor and canceller."""
    w3 = anvil
    tl = _deploy(w3, *artifacts["RoleTimelockLike"])
    for role in (PROPOSER, EXECUTOR, CANCELLER):
        _send(w3, tl.functions.grantRole(role, w3.eth.accounts[5]))
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(tl.address))
    return w3, owned, tl


# ---- a timelock is a component, not only a node

def test_draft_declares_a_timelock_as_a_component_with_its_role_holders(timelocked):
    w3, owned, tl = timelocked
    d = draft(w3, [owned.address], "T", **REPLAY)
    assert [c["address"] for c in d["components"]] == [owned.address, tl.address]
    assert d["scope"]["components"] == [c["componentId"] for c in d["components"]]
    tl_cid = d["components"][1]["componentId"]
    held = {(p["role"], next(n["address"] for n in d["nodes"] if n["nodeId"] == p["controllerNodeId"]))
            for p in d["powers"] if p["target"] == tl_cid}
    key = w3.eth.accounts[5]
    assert held == {("DEFAULT_ADMIN_ROLE", tl.address), ("PROPOSER_ROLE", key), ("EXECUTOR_ROLE", key), ("CANCELLER_ROLE", key)}
    report = Checker(w3, **REPLAY).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == [] and report["outOfScope"] == []


def test_a_timelock_left_as_a_node_checks_clean_but_is_named_out_of_scope(timelocked):
    """The shape 0.16.0 drafted: every record matches the chain and nothing is undisclosed, while the one key that
    holds every role on the timelock appears nowhere in the file. The check has to say so."""
    w3, owned, tl = timelocked
    d = draft(w3, [owned.address], "T", expand_timelocks=False, **REPLAY)
    assert [c["address"] for c in d["components"]] == [owned.address]
    assert w3.eth.accounts[5] not in json.dumps(d)
    report = Checker(w3, **REPLAY).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == []
    assert report["summary"]["outOfScope"] == 1
    [o] = report["outOfScope"]
    assert o["address"] == tl.address and o["delay"] == 86400 and o["complete"] is True
    assert {(h["role"], h["holder"], h["holderType"]) for h in o["observed"]} == {
        ("DEFAULT_ADMIN_ROLE", tl.address, "TIMELOCK"), ("PROPOSER_ROLE", w3.eth.accounts[5], "EOA"),
        ("EXECUTOR_ROLE", w3.eth.accounts[5], "EOA"), ("CANCELLER_ROLE", w3.eth.accounts[5], "EOA")}
    text = render(report)
    assert "out of scope 1" in text and f"OUT OF SCOPE timelock {tl.address}" in text
    assert f"PROPOSER_ROLE {w3.eth.accounts[5]} (EOA)" in text


def test_out_of_scope_fails_the_check_only_when_strict(timelocked, tmp_path, capsys):
    w3, owned, _ = timelocked
    rpc = w3.provider.endpoint_uri
    args = ["--rpc", rpc, "--from-block", "0", "--logs-rpc", rpc]
    assert main(["disclosure", "draft", owned.address, "--name", "T", "--no-expand-timelocks", *args]) == 0
    f = tmp_path / "node-only.json"
    f.write_text(capsys.readouterr().out)
    assert main(["disclosure", "check", str(f), *args]) == 0             # a note, not a failure: old files keep passing
    assert "OUT OF SCOPE" in capsys.readouterr().out
    assert main(["disclosure", "check", str(f), "--strict", *args]) == 1
    capsys.readouterr()
    assert main(["disclosure", "draft", owned.address, "--name", "T", *args]) == 0
    f.write_text(capsys.readouterr().out)
    assert main(["disclosure", "check", str(f), "--strict", *args]) == 0  # the default draft has nothing out of scope


def test_an_open_executor_is_declared_as_anyone(timelocked):
    w3, owned, tl = timelocked
    _send(w3, tl.functions.grantRole(EXECUTOR, "0x" + "00" * 20))
    d = draft(w3, [owned.address], "T", **REPLAY)
    anyone = next(n for n in d["nodes"] if n["nodeId"] == "anyone")
    assert anyone["address"] == "0x" + "00" * 20
    assert any(p.get("role") == "EXECUTOR_ROLE" and p["controllerNodeId"] == "anyone" for p in d["powers"])
    report = Checker(w3, **REPLAY).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == []


def test_a_compound_style_timelock_declares_its_admin(anvil, artifacts):  # noqa: F811
    """A Compound-style timelock has no owner(): its admin() holds every call it has. That is its OWNERSHIP."""
    w3 = anvil
    tl = _deploy(w3, *artifacts["CompoundTimelockLike"])
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(tl.address))
    d = draft(w3, [owned.address], "T")
    tl_cid = next(c["componentId"] for c in d["components"] if c["address"] == tl.address)
    [power] = [p for p in d["powers"] if p["target"] == tl_cid]
    assert power["kind"] == "OWNERSHIP"
    assert next(n["address"] for n in d["nodes"] if n["nodeId"] == power["controllerNodeId"]) == w3.eth.accounts[0]
    assert any(e["kind"] == "OWNER_OF" and e["to"].startswith("timelock-") for e in d["edges"])
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == [] and report["outOfScope"] == []
    d["powers"] = [p for p in d["powers"] if p["target"] != tl_cid]         # the admin left out
    assert [(u["kind"], u["holder"]) for u in Checker(w3).check(d)["undisclosed"]] == [("OWNERSHIP", w3.eth.accounts[0])]


# ---- what is attached to a multisig: modules and a guard

@pytest.fixture
def safe_with_module(anvil, artifacts):  # noqa: F811
    """A contract owned by a 2-of-4 Safe that has one module enabled: the module executes without the four signers."""
    w3 = anvil
    safe = _deploy(w3, *artifacts["SafeWithModule"])
    _send(w3, safe.functions.addModule(w3.eth.accounts[6]))
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(safe.address))
    return w3, owned, safe


def test_draft_declares_a_safes_module_and_the_check_holds_it(safe_with_module):
    w3, owned, safe = safe_with_module
    d = draft(w3, [owned.address], "T")
    addr = {n["nodeId"]: n["address"] for n in d["nodes"]}
    [e] = [e for e in d["edges"] if e["kind"] == "MODULE_OF"]
    assert (addr[e["from"]], addr[e["to"]]) == (w3.eth.accounts[6], safe.address)
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["outOfScope"] == []
    assert {r["status"] for r in report["results"] if r["id"] == e["edgeId"]} == {"ok"}
    node = next(n for n in d["nodes"] if n["nodeId"] == e["from"])
    node["address"] = w3.eth.accounts[8]                    # a module that is not enabled
    report = Checker(w3).check(d)
    [r] = [r for r in report["results"] if r["id"] == e["edgeId"]]
    assert r["status"] == "mismatch" and "not an enabled module on-chain" in r["detail"]
    assert [o["observed"][0]["holder"] for o in report["outOfScope"]] == [w3.eth.accounts[6]]     # and the real one is now undeclared


def test_a_safe_whose_module_is_not_declared_is_named_out_of_scope(safe_with_module, tmp_path, capsys):
    """Threshold and owner count match, nothing is undisclosed on the component, and the file never names the one
    address that can act for the Safe without any signer."""
    w3, owned, safe = safe_with_module
    d = draft(w3, [owned.address], "T")
    d["edges"] = [e for e in d["edges"] if e["kind"] != "MODULE_OF"]
    d["protocol"]["manifestHash"] = manifest_hash(d)
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == [] and report["summary"]["outOfScope"] == 1
    [o] = report["outOfScope"]
    assert (o["type"], o["address"], o["threshold"], o["controllerCount"]) == ("MULTISIG", safe.address, 2, 4)
    assert o["observed"] == [{"role": "module", "holder": w3.eth.accounts[6], "holderType": "EOA"}]
    text = render(report)
    assert f"OUT OF SCOPE multisig {safe.address} (2 of 4)" in text and "MODULE_OF" in text
    f = tmp_path / "d.json"
    f.write_text(json.dumps(d))
    rpc = w3.provider.endpoint_uri
    assert main(["disclosure", "check", str(f), "--rpc", rpc, "--no-roles-from-logs"]) == 0
    assert main(["disclosure", "check", str(f), "--rpc", rpc, "--no-roles-from-logs", "--strict"]) == 1


def test_a_transaction_guard_is_declared_and_missed_when_left_out(anvil, artifacts):  # noqa: F811
    w3 = anvil
    safe = _deploy(w3, *artifacts["SafeWithGuardLike"])       # guard 0x1111…1111 in the guard slot
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(safe.address))
    d = draft(w3, [owned.address], "T")
    addr = {n["nodeId"]: n["address"] for n in d["nodes"]}
    [g] = [e for e in d["edges"] if e["kind"] == "GUARD_OF"]
    assert int(addr[g["from"]], 16) == int("11" * 20, 16) and addr[g["to"]] == safe.address
    assert Checker(w3).check(d)["outOfScope"] == []
    d["edges"] = [e for e in d["edges"] if e["kind"] != "GUARD_OF"]
    [o] = Checker(w3).check(d)["outOfScope"]
    assert [h["role"] for h in o["observed"]] == ["guard"]


def test_a_delay_modifiers_own_modules_are_declared(anvil, artifacts):  # noqa: F811
    """A Zodiac Delay modifier is a module that has modules: whoever is enabled on it can queue for the Safe."""
    w3 = anvil
    safe = _deploy(w3, *artifacts["SafeWithModule"])
    delay = _deploy(w3, *artifacts["DelayModuleLike"])
    _send(w3, delay.functions.addModule(w3.eth.accounts[7]))
    _send(w3, safe.functions.addModule(delay.address))
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(safe.address))
    d = draft(w3, [owned.address], "T")
    addr = {n["nodeId"]: n["address"] for n in d["nodes"]}
    pairs = {(addr[e["from"]], addr[e["to"]]) for e in d["edges"] if e["kind"] == "MODULE_OF"}
    assert pairs == {(delay.address, safe.address), (w3.eth.accounts[7], delay.address)}
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["outOfScope"] == []


# ---- an older multisig is a multisig

def test_legacy_multisig_is_read_with_its_threshold(anvil, artifacts, tmp_path):  # noqa: F811
    w3 = anvil
    ms = _deploy(w3, *artifacts["LegacyMultisigLike"])
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(ms.address))
    p = Prober(w3)
    p.probe(owned.address)
    n = p.seen[ms.address]
    assert n.kind == "legacy-multisig" and n.safe_threshold == 2 and len(n.safe_owners) == 3
    assert "multisig 2-of-3" in describe(n)
    cfg = suggest_config(p, "http://x", "anvil", "eth", "Test")
    assert "Test Multisig" in cfg and "safes:" not in cfg          # not a Safe: the Safe Transaction Service does not know it
    d = draft(w3, [owned.address], "T")
    node = next(x for x in d["nodes"] if x["address"] == ms.address)
    assert (node["type"], node["threshold"], node["controllerCount"]) == ("MULTISIG", 2, 3)
    assert Checker(w3).check(d)["summary"]["mismatch"] == 0
    node["threshold"] = 3
    report = Checker(w3).check(d)
    assert any(r["status"] == "mismatch" and "threshold declared 3, on-chain 2" in r["detail"] for r in report["results"])


def test_a_signer_swap_that_keeps_the_count_is_a_mismatch(anvil, artifacts):  # noqa: F811
    """Threshold and owner count do not move when one signer replaces another. With the signer set declared, they do."""
    w3 = anvil
    ms = _deploy(w3, *artifacts["LegacyMultisigLike"])
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(ms.address))
    assert "controllers" not in next(x for x in draft(w3, [owned.address], "T")["nodes"] if x["address"] == ms.address)
    d = draft(w3, [owned.address], "T", signers=True)
    node = next(x for x in d["nodes"] if x["address"] == ms.address)
    assert [int(x, 16) for x in node["controllers"]] == [0x1001, 0x1002, 0x1003]
    assert Checker(w3).check(d)["summary"]["mismatch"] == 0
    node["controllers"][0] = w3.eth.accounts[9]              # same count, same threshold, a different signer
    report = Checker(w3).check(d)
    [r] = [r for r in report["results"] if r["record"] == "node" and r["id"] == node["nodeId"]]
    assert r["status"] == "mismatch" and "on-chain, not declared:" in r["detail"] and "declared, not on-chain:" in r["detail"]
    eoa = next(x for x in d["nodes"] if x["type"] == "EOA") if any(x["type"] == "EOA" for x in d["nodes"]) else None
    if eoa:
        eoa["controllers"] = []
        assert any("declares controllers, but the node is EOA" in r["detail"] for r in Checker(w3).check(d)["results"])


def test_a_safe_is_still_a_safe(anvil, artifacts):  # noqa: F811
    w3 = anvil
    ms = _deploy(w3, *artifacts["MultisigLike"])       # getThreshold() + getOwners()
    assert Prober(w3).probe(ms.address).kind == "safe"


# ---- a proxy that swaps its logic through setTarget()

def test_set_target_proxy_is_upgradeable_by_its_owner(anvil, artifacts):  # noqa: F811
    w3 = anvil
    logic = _deploy(w3, *artifacts["Admin"])
    proxy = _deploy(w3, *artifacts["TargetProxyLike"])
    n = Prober(w3).probe(proxy.address)
    assert n.kind == "contract" and n.implementation is None     # target() unset: nothing to swap yet
    _send(w3, proxy.functions.setTarget(logic.address))
    n = Prober(w3).probe(proxy.address)
    assert (n.kind, n.implementation, n.proxy_admin, n.upgrade_fn) == ("proxy", logic.address, w3.eth.accounts[0], "setTarget(address)")
    assert any("setTarget(address) replaces the logic contract" in x and "reverts from a stranger" in x for x in n.notes)
    d = draft(w3, [proxy.address], "T")
    [comp] = d["components"]
    assert comp["upgradeable"] is True and comp["implementation"] == logic.address
    [up] = [p for p in d["powers"] if p["kind"] == "UPGRADE"]
    assert next(x["address"] for x in d["nodes"] if x["nodeId"] == up["controllerNodeId"]) == w3.eth.accounts[0]
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["summary"]["unverifiable"] == 0 and report["undisclosed"] == []
    comp["upgradeable"] = False        # what a slot-only reader would have declared
    assert any(r["status"] == "mismatch" and "upgradeable declared False, on-chain True" in r["detail"]
               for r in Checker(w3).check(d)["results"])
    p = Prober(w3)
    p.probe(proxy.address)
    p.prove()
    assert any(pr.proven and pr.fn == "setTarget(address)" for pr in p.seen[proxy.address].proofs)


def test_foundry_drift_test_pins_the_new_shapes(anvil, artifacts, tmp_path, capsys):  # noqa: F811
    """`probe --foundry` pins a legacy multisig's required() and owners, and a setTarget proxy's target(): swapping the
    logic contract fails the drift test by name."""
    w3 = anvil
    rpc = w3.provider.endpoint_uri
    ms = _deploy(w3, *artifacts["LegacyMultisigLike"])
    logic, logic2 = _deploy(w3, *artifacts["Admin"]), _deploy(w3, *artifacts["Admin"])
    proxy = _deploy(w3, *artifacts["TargetProxyLike"])
    _send(w3, proxy.functions.setTarget(logic.address))
    _send(w3, proxy.functions.setTarget(logic.address))     # one more block, so the pinned block is not the last one
    src = _generate(capsys, tmp_path, ["--rpc", rpc, proxy.address, ms.address])
    assert '_uint(t, abi.encodeWithSignature("required()"), 2, "required()");' in src
    assert f'_addr(t, abi.encodeWithSignature("target()"), {logic.address}, "target()");' in src
    res = _forge(tmp_path, rpc)
    assert {st for st, _ in res.values()} == {"Success"}, res
    _send(w3, proxy.functions.setTarget(logic2.address))
    res = _forge(tmp_path, rpc)
    status, reason = res[_test_for(res, proxy.address)]
    assert status == "Failure" and "target()" in reason
    assert res[_test_for(res, ms.address)][0] == "Success"


def test_set_target_gate_is_never_assumed_to_be_the_owner(anvil, artifacts):  # noqa: F811
    w3 = anvil
    logic = _deploy(w3, *artifacts["Admin"])
    proxy = _deploy(w3, *artifacts["TargetProxyOtherGate"])
    _send(w3, proxy.functions.seed(logic.address))
    n = Prober(w3).probe(proxy.address)
    assert n.kind == "proxy" and n.implementation == logic.address and n.proxy_admin is None
    assert any("who may call it could not be read from state" in x for x in n.notes)
    d = draft(w3, [proxy.address], "T")
    assert [p["kind"] for p in d["powers"]] == ["OWNERSHIP"]          # the owner is declared; the swap is not pinned on it
    report = Checker(w3).check(d)
    [comp] = [r for r in report["results"] if r["record"] == "component"]
    assert comp["status"] == "unverifiable" and "setTarget(address)" in comp["detail"]


# ---- a UUPS upgrade, settled by simulation

@pytest.fixture
def uups(anvil, artifacts):  # noqa: F811
    w3 = anvil
    impl = _deploy(w3, *artifacts["UUPSImplLike"])
    proxy = _deploy(w3, *artifacts["ERC1967ProxyLike"])
    acct = w3.eth.accounts[0]
    w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(
        {"from": acct, "to": proxy.address, "data": "0x" + impl.address[2:].lower().rjust(64, "0")}))
    via = w3.eth.contract(address=proxy.address, abi=artifacts["UUPSImplLike"][0])
    _send(w3, via.functions.initialize())
    assert via.functions.owner().call() == acct
    return w3, via, impl


def test_uups_upgrade_authority_is_settled_by_simulation(uups):
    w3, proxy, impl = uups
    n = Prober(w3).probe(proxy.address)
    assert n.implementation == impl.address and n.proxy_admin is None      # no slot names the upgrader
    d = draft(w3, [proxy.address], "T")
    [comp] = d["components"]
    [up] = [p for p in d["powers"] if p["kind"] == "UPGRADE"]
    owner_node = next(x for x in d["nodes"] if x["address"] == w3.eth.accounts[0])
    assert up["controllerNodeId"] == comp["adminNodeId"] == owner_node["nodeId"]
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["summary"]["unverifiable"] == 0 and report["undisclosed"] == []
    by_id = {r["id"]: r for r in report["results"]}
    assert "settled by simulation" in by_id[comp["componentId"]]["detail"]
    assert "upgradeToAndCall succeeds from it and reverts from a stranger" in by_id[up["powerId"]]["detail"]


def test_uups_wrong_controller_is_unverifiable_never_ok(uups):
    """A simulated revert does not prove who holds the upgrade, so a wrong controller is not called a mismatch --
    and it is never called ok."""
    w3, proxy, _ = uups
    d = draft(w3, [proxy.address], "T")
    up = next(p for p in d["powers"] if p["kind"] == "UPGRADE")
    d["nodes"].append({"nodeId": "eoa-other", "type": "EOA", "address": w3.eth.accounts[7]})
    up["controllerNodeId"] = "eoa-other"
    report = Checker(w3).check(d)
    by_id = {r["id"]: r for r in report["results"]}
    assert by_id[up["powerId"]]["status"] == "unverifiable"
    assert "reverts from it as it does from a stranger" in by_id[up["powerId"]]["detail"]
    assert by_id[d["components"][0]["componentId"]]["status"] == "unverifiable"


def test_a_uups_disclosure_without_an_upgrade_power_reads_as_before(uups):
    """A file drafted by 0.16.0 declares no UPGRADE power on a UUPS proxy. It must keep its old result: the component
    unverifiable, nothing newly undisclosed."""
    w3, proxy, _ = uups
    d = draft(w3, [proxy.address], "T")
    d["powers"] = [p for p in d["powers"] if p["kind"] != "UPGRADE"]
    d["components"][0].pop("adminNodeId")
    d["protocol"]["manifestHash"] = manifest_hash(d)
    report = Checker(w3).check(d)
    [comp] = [r for r in report["results"] if r["record"] == "component"]
    assert comp["status"] == "unverifiable" and "(UUPS)" in comp["detail"]
    assert report["undisclosed"] == [] and report["summary"]["mismatch"] == 0


def test_an_upgrade_gated_through_a_role_registry_is_found_and_proven(anvil, artifacts):  # noqa: F811
    """The proxy has no owner() and no slot names its upgrader: it asks roleRegistry() who may upgrade, and the registry's
    owner is a timelock. The draft follows the registry, proves the timelock by simulation, and declares the timelock
    with its own role holders."""
    w3 = anvil
    acct = w3.eth.accounts
    tl = _deploy(w3, *artifacts["RoleTimelockLike"])
    _send(w3, tl.functions.grantRole(PROPOSER, acct[5]))
    registry = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, registry.functions.setOwner(tl.address))
    impl = _deploy(w3, *artifacts["RegistryUUPSImplLike"])
    proxy = _deploy(w3, *artifacts["ERC1967ProxyLike"])
    w3.eth.wait_for_transaction_receipt(w3.eth.send_transaction(
        {"from": acct[0], "to": proxy.address, "data": "0x" + impl.address[2:].lower().rjust(64, "0")}))
    via = w3.eth.contract(address=proxy.address, abi=artifacts["RegistryUUPSImplLike"][0])
    _send(w3, via.functions.initialize(registry.address))
    n = Prober(w3).probe(proxy.address)
    assert n.owner is None and n.proxy_admin is None and list(n.named.values()) == [registry.address]
    d = draft(w3, [proxy.address], "T", **REPLAY)
    [up] = [p for p in d["powers"] if p["kind"] == "UPGRADE"]
    assert next(x["address"] for x in d["nodes"] if x["nodeId"] == up["controllerNodeId"]) == tl.address
    assert up["delay"] == 86400                                             # the upgrade waits the timelock's delay
    assert tl.address in [c["address"] for c in d["components"]]            # and the timelock is a component of its own
    assert any(p.get("role") == "PROPOSER_ROLE" for p in d["powers"])
    report = Checker(w3, **REPLAY).check(d)
    assert report["summary"]["mismatch"] == 0 and report["summary"]["unverifiable"] == 0
    assert report["undisclosed"] == [] and report["outOfScope"] == []


# ---- control in flight, and code that is a set

def test_a_pending_owner_is_declared_and_missed_when_left_out(anvil, artifacts):  # noqa: F811
    """Mid-way through a two-step transfer the named successor can take the contract by accepting. A disclosure that
    lists only the current owner leaves that out."""
    w3 = anvil
    own = _deploy(w3, *artifacts["TwoStepOwnable"])
    d = draft(w3, [own.address], "T")
    assert [p["kind"] for p in d["powers"]] == ["OWNERSHIP"]                 # no transfer in flight: nothing pending
    _send(w3, own.functions.transferOwnership(w3.eth.accounts[4]))
    stale = Checker(w3).check(d)
    assert [(u["kind"], u["holder"]) for u in stale["undisclosed"]] == [("PENDING_OWNERSHIP", w3.eth.accounts[4])]
    d = draft(w3, [own.address], "T")
    [pending] = [p for p in d["powers"] if p["kind"] == "PENDING_OWNERSHIP"]
    assert next(n["address"] for n in d["nodes"] if n["nodeId"] == pending["controllerNodeId"]) == w3.eth.accounts[4]
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == []
    _send(w3, own.functions.acceptOwnership(), sender=w3.eth.accounts[4])    # accepted: the file is now stale twice over
    report = Checker(w3).check(d)
    bad = {r["id"] for r in report["results"] if r["status"] == "mismatch"}
    assert pending["powerId"] in bad and any(i.startswith("ownership-") for i in bad)


def test_a_diamonds_facets_are_declared_and_held_to_the_chain(anvil, artifacts):  # noqa: F811
    w3 = anvil
    dia = _deploy(w3, *artifacts["DiamondLike"])
    d = draft(w3, [dia.address], "T")
    [comp] = d["components"]
    assert comp["upgradeable"] is True and "implementation" not in comp
    assert len(comp["facets"]) >= 1 and set(comp["facets"]) == set(Prober(w3).probe(dia.address).facets)
    assert Checker(w3).check(d)["summary"]["mismatch"] == 0
    comp["facets"] = [*comp["facets"], w3.eth.accounts[9]]                  # a facet the chain does not have
    [r] = [r for r in Checker(w3).check(d)["results"] if r["record"] == "component"]
    assert r["status"] == "mismatch" and "declared, not on-chain:" in r["detail"]


def test_an_access_managers_delay_per_holder_is_declared_and_checked(anvil, artifacts):  # noqa: F811
    """One role, two holders: the manager makes one wait a week and lets the other act at once. That delay belongs to
    the (role, holder) pair, and a disclosure that drops it makes the two look alike."""
    w3 = anvil
    am, target = _deploy(w3, *artifacts["AccessManagerLike"]), _deploy(w3, *artifacts["ManagedLike"])
    _send(w3, target.functions.setAuthority(am.address))
    slow, fast = w3.eth.accounts[3], w3.eth.accounts[4]
    _send(w3, am.functions.grant(0, slow, 7 * 86400))
    _send(w3, am.functions.grant(0, fast, 0))
    d = draft(w3, [target.address], "T", **REPLAY)
    addr = {n["nodeId"]: n["address"] for n in d["nodes"]}
    delays = {addr[p["controllerNodeId"]]: p["executionDelay"] for p in d["powers"] if p.get("role") == "accessManager:0"}
    assert delays == {slow: 7 * 86400, fast: 0}
    report = Checker(w3, **REPLAY).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == []
    power = next(p for p in d["powers"] if addr[p["controllerNodeId"]] == slow)
    power["executionDelay"] = 0                       # the file now says the slow holder is instant
    [r] = [r for r in Checker(w3, **REPLAY).check(d)["results"] if r["id"] == power["powerId"]]
    assert r["status"] == "mismatch" and "executionDelay declared 0s, on-chain 604800s" in r["detail"]
    del power["executionDelay"]                       # a file from before this field: checked as it always was
    assert Checker(w3, **REPLAY).check(d)["summary"]["mismatch"] == 1     # only the manifest hash, which the edit broke


# ---- a governor is not just a contract

def test_a_governor_is_typed_with_its_voting_parameters(anvil, artifacts):  # noqa: F811
    """The proposer on a timelock is a governor: proposals pass by vote, after a delay and a voting period. Drafted as a
    plain contract node, that reads the same as any contract holding the proposer role."""
    w3 = anvil
    gov = _deploy(w3, *artifacts["GovernorLike"])
    tl = _deploy(w3, *artifacts["RoleTimelockLike"])
    _send(w3, tl.functions.grantRole(PROPOSER, gov.address))
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(tl.address))
    n = Prober(w3).probe(gov.address)
    assert (n.voting_delay, n.voting_period, n.proposal_threshold, n.voting_clock) == (7200, 50400, 1000 * 10**18, "blocknumber")
    assert "governor votingDelay=7200 blocks" in describe(n)
    d = draft(w3, [owned.address], "T", **REPLAY)
    node = next(x for x in d["nodes"] if x["address"] == gov.address)
    assert node["type"] == "GOVERNOR" and node["nodeId"].startswith("governor-")
    assert (node["votingDelay"], node["votingPeriod"], node["votingClock"], node["proposalThreshold"]) == (7200, 50400, "blocknumber", str(1000 * 10**18))
    assert Checker(w3, **REPLAY).check(d)["summary"]["mismatch"] == 0
    _send(w3, gov.functions.setVotingPeriod(100))                       # the vote gets much shorter: the file is stale
    [r] = [r for r in Checker(w3, **REPLAY).check(d)["results"] if r["record"] == "node" and r["id"] == node["nodeId"]]
    assert r["status"] == "mismatch" and "votingPeriod declared 50400, on-chain 100" in r["detail"]


def test_governor_is_a_claim_and_contract_is_not_wrong(anvil, artifacts):  # noqa: F811
    w3 = anvil
    gov = _deploy(w3, *artifacts["GovernorLike"])
    plain = _deploy(w3, *artifacts["SettableOwner"])
    owned = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, owned.functions.setOwner(gov.address))
    d = draft(w3, [owned.address], "T")
    node = next(x for x in d["nodes"] if x["address"] == gov.address)
    older = {**node, "type": "CONTRACT"}                              # how a file drafted before this named it
    for k in ("votingDelay", "votingPeriod", "votingClock", "proposalThreshold"):
        older.pop(k)
    d["nodes"] = [older if x is node else x for x in d["nodes"]]
    [r] = [r for r in Checker(w3).check(d)["results"] if r["record"] == "node" and r["id"] == node["nodeId"]]
    assert r["status"] == "ok"                                        # a governor is a contract: the older file is still right
    d["nodes"].append({"nodeId": "claimed", "type": "GOVERNOR", "address": plain.address})
    [r] = [r for r in Checker(w3).check(d)["results"] if r["id"] == "claimed"]
    assert r["status"] == "unverifiable" and "not confirmed as a governor" in r["detail"]


def test_a_fallback_that_answers_everything_is_not_a_governor(anvil, artifacts):  # noqa: F811
    w3 = anvil
    junk = _deploy(w3, *artifacts["CatchAll"])
    assert Prober(w3).probe(junk.address).voting_period is None


# ---- when the logs cannot be replayed

def test_role_holders_fall_back_to_an_explorer_and_say_so(anvil, artifacts, monkeypatch):  # noqa: F811
    """The log endpoint serves ranges too narrow to replay. Holders then come from an explorer's list of grants, each
    confirmed with hasRole: a revoked grant is dropped, and the output says where the list came from."""
    from ownerwatch import probe
    w3 = anvil
    acct = w3.eth.accounts
    rl = _deploy(w3, *artifacts["RoleLog"])
    pool_admin, pauser = Web3.keccak(text="POOL_ADMIN"), Web3.keccak(text="PAUSER_ROLE")
    for tx in (rl.functions.grantRole(pool_admin, acct[3]), rl.functions.grantRole(pauser, acct[4]), rl.functions.revokeRole(pauser, acct[4])):
        _send(w3, tx)

    def too_narrow(self, *a, **k):
        raise probe.LogRangeTooNarrow("eth_getLogs on this RPC is limited to about 100 blocks a request")
    monkeypatch.setattr(Prober, "_get_logs_split", too_narrow)
    hx = lambda b: "0x" + bytes(b).hex()                          # noqa: E731
    grants = {hx(bytes(32)): {acct[0]}, hx(pool_admin): {acct[3]}, hx(pauser): {acct[4]}}      # every grant ever, as an index lists them
    monkeypatch.setattr(probe, "explorer_role_grants", lambda chain, addr, to_block: (grants, "explorer.test"))
    d = draft(w3, [rl.address], "T", **REPLAY)
    addr = {n["nodeId"]: n["address"] for n in d["nodes"]}
    holders = {addr[p["controllerNodeId"]] for p in d["powers"] if p["kind"] == "ROLE"}
    assert holders == {acct[0], acct[3]}                          # the revoked pauser is not a holder
    assert "explorer.test" in d["scope"]["assumptions"][0] and "an index can miss a grant" in d["scope"]["assumptions"][0]
    report = Checker(w3, **REPLAY).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == []
    assert "explorer.test" in report["scope"] and "confirmed with hasRole" in report["scope"]
    monkeypatch.setattr(probe, "explorer_role_grants", lambda chain, addr, to_block: None)    # no explorer either: an error, not a guess
    with pytest.raises(probe.LogRangeTooNarrow):
        draft(w3, [rl.address], "T", **REPLAY)


# ---- controllers a contract names through a getter of its own

def test_named_controllers_are_declared_and_missed_when_left_out(anvil, artifacts):  # noqa: F811
    """curator() and fundsHolder() are control the contract itself points at. A draft that listed only the owner checked
    clean and said nothing about them."""
    w3 = anvil
    vault = _deploy(w3, *artifacts["FundsLike"])
    holder, curator = w3.eth.accounts[5], w3.eth.accounts[6]
    _send(w3, vault.functions.set(holder, curator))
    d = draft(w3, [vault.address], "T")
    addr = {n["nodeId"]: n["address"] for n in d["nodes"]}
    named = {p["getter"]: addr[p["controllerNodeId"]] for p in d["powers"] if p["kind"] == "NAMED"}
    assert named == {"fundsHolder()": holder, "curator()": curator}
    report = Checker(w3).check(d)
    assert report["summary"]["mismatch"] == 0 and report["undisclosed"] == []
    only_owner = {**d, "powers": [p for p in d["powers"] if p["kind"] != "NAMED"]}
    missing = Checker(w3).check(only_owner)["undisclosed"]
    assert {(u["kind"], u["role"], u["holder"]) for u in missing} == {("NAMED", "fundsHolder()", holder), ("NAMED", "curator()", curator)}
    _send(w3, vault.functions.set(holder, w3.eth.accounts[7]))          # the curator changes: the file is stale
    report = Checker(w3).check(d)
    bad = [r for r in report["results"] if r["status"] == "mismatch" and r["record"] == "power"]
    assert len(bad) == 1 and "NAMED over" in bad[0]["detail"]


def test_dao_and_emergency_admins_are_declared(anvil, artifacts):  # noqa: F811
    w3 = anvil
    c = _deploy(w3, *artifacts["CurveAdminLike"])
    _send(w3, c.functions.set(w3.eth.accounts[3], w3.eth.accounts[4]))
    d = draft(w3, [c.address], "T")
    assert sorted(p["getter"] for p in d["powers"] if p["kind"] == "NAMED") == ["dao()", "emergency()"]
    assert Checker(w3).check(d)["undisclosed"] == []


def test_an_authorizer_and_a_kernel_are_declared(anvil, artifacts):  # noqa: F811
    """A Balancer-style vault answers to its authorizer and an Aragon app to its kernel: both are named by a getter."""
    w3 = anvil
    auth = _deploy(w3, *artifacts["EnumerableAuthorizer"])
    vault = _deploy(w3, *artifacts["VaultLike"])
    _send(w3, vault.functions.setAuthorizer(auth.address))
    d = draft(w3, [vault.address], "T")
    [p] = [p for p in d["powers"] if p["kind"] == "NAMED"]
    assert p["getter"] == "getAuthorizer()" and next(n["address"] for n in d["nodes"] if n["nodeId"] == p["controllerNodeId"]) == auth.address
    assert Checker(w3).check(d)["undisclosed"] == []
    assert [(u["kind"], u["role"]) for u in Checker(w3).check({**d, "powers": []})["undisclosed"]] == [("NAMED", "getAuthorizer()")]
    app = _deploy(w3, *artifacts["AragonAppLike"])
    d = draft(w3, [app.address], "T")
    assert [p["getter"] for p in d["powers"] if p["kind"] == "NAMED"] == ["kernel()"]
    assert Checker(w3).check(d)["summary"]["mismatch"] == 0


def test_a_ward_is_declared_and_checked(anvil, artifacts):  # noqa: F811
    from ownerwatch.probe import SKY_PAUSE_PROXY
    w3 = anvil
    c = _deploy(w3, *artifacts["WardsLike"])
    assert [p["kind"] for p in draft(w3, [c.address], "T")["powers"]] == []          # nobody authorised yet
    _send(w3, c.functions.rely(SKY_PAUSE_PROXY))
    d = draft(w3, [c.address], "T")
    [ward] = [p for p in d["powers"] if p["kind"] == "WARD"]
    assert next(n["address"] for n in d["nodes"] if n["nodeId"] == ward["controllerNodeId"]) == SKY_PAUSE_PROXY
    assert Checker(w3).check(d)["summary"]["mismatch"] == 0
    d["powers"] = []
    assert [(u["kind"], u["holder"]) for u in Checker(w3).check(d)["undisclosed"]] == [("WARD", SKY_PAUSE_PROXY)]


def test_every_ward_is_listed_from_the_logs(anvil, artifacts, capsys):  # noqa: F811
    """A wards mapping does not list its members, and the probe on its own tests one candidate. The contract's rely /
    deny logs name everyone to ask, in either form they are logged, and wards(address) answers for each."""
    w3 = anvil
    deployer, a1, a2, a3 = w3.eth.accounts[:4]
    by_event, by_note = _deploy(w3, *artifacts["WardsEventLike"]), _deploy(w3, *artifacts["WardsNoteLike"])
    for c in (by_event, by_note):
        _send(w3, c.functions.rely(a1))
        _send(w3, c.functions.rely(a2))
        _send(w3, c.functions.deny(a1))
    p = Prober(w3)
    assert p.probe(by_event.address).has_wards and p.probe(by_event.address).wards == []      # nobody it knows to ask
    assert p.ward_history(by_event.address, 0) == sorted([deployer, a2])
    # the older form: the first ward was set in the constructor with no log. It is found as the caller of rely
    assert p.ward_history(by_note.address, 0) == sorted([deployer, a2])
    assert any(f"ward is an EOA {a2}" in note for note in p.seen[by_note.address].notes)
    assert not Prober(w3).probe(_deploy(w3, *artifacts["CatchAll"]).address).has_wards          # answers everything: not a mapping

    d = draft(w3, [by_event.address, by_note.address], "T", **REPLAY)
    wards = {(pw["target"], next(n["address"] for n in d["nodes"] if n["nodeId"] == pw["controllerNodeId"]))
             for pw in d["powers"] if pw["kind"] == "WARD"}
    assert len(wards) == 4 and {a for _, a in wards} == {deployer, a2}
    assert any("replaying rely / deny logs" in x for x in d["scope"]["assumptions"])
    assert Checker(w3, **REPLAY).check(d)["summary"] == {"ok": Checker(w3, **REPLAY).check(d)["summary"]["ok"], "mismatch": 0,
                                                         "unverifiable": 0, "undisclosed": 0, "outOfScope": 0}
    _send(w3, by_note.functions.rely(a3))                           # a ward the file does not name
    res = Checker(w3, **REPLAY).check(d)
    assert [(u["kind"], u["holder"]) for u in res["undisclosed"]] == [("WARD", a3)] and "every Maker-style ward" in res["scope"]
    quiet = Checker(w3).check(d)                                    # without the replay the new ward is not seen, and the scope says so
    assert quiet["undisclosed"] == [] and "only Sky's pause proxy is tested" in quiet["scope"]

    assert main(["probe", "--rpc", w3.provider.endpoint_uri, "--markdown", by_note.address]) == 0
    assert "rerun with --roles-from-logs to replay its rely / deny logs" in capsys.readouterr().out
    assert main(["probe", "--rpc", w3.provider.endpoint_uri, "--markdown", "--roles-from-logs", "--from-block", "0", by_note.address]) == 0
    out = capsys.readouterr().out
    assert "rerun with --roles-from-logs to replay its rely" not in out and a3 in out


def _timelocked_proxy(w3, artifacts):  # noqa: F811
    """A pause proxy as Maker has it: a contract whose owner is a timelock."""
    pause = _deploy(w3, *artifacts["DSPauseLike"])
    proxy = _deploy(w3, *artifacts["PauseProxyLike"])
    _send(w3, proxy.functions.setOwner(pause.address))
    return proxy


def _ward_notes(p, c):
    return sorted(x for x in p.seen[c.address].notes if x.startswith("ward is "))


def test_two_contracts_that_are_each_others_ward_are_not_a_way_around_the_timelock(anvil, artifacts):  # noqa: F811
    """Maker-style contracts authorise each other as a matter of course: a liquidation module and its auction contracts
    are wards of one another. That loop is not a controller outside the timelock. What decides is who controls the loop
    from outside: here a proxy owned by a timelock, then also a plain key."""
    w3 = anvil
    deployer, key = w3.eth.accounts[0], w3.eth.accounts[4]
    proxy = _timelocked_proxy(w3, artifacts)
    a, b = _deploy(w3, *artifacts["WardsEventLike"]), _deploy(w3, *artifacts["WardsEventLike"])
    for c, other in ((a, b), (b, a)):
        _send(w3, c.functions.rely(other.address))
        _send(w3, c.functions.rely(proxy.address))
        _send(w3, c.functions.deny(deployer))
    p = Prober(w3)
    for c in (a, b):
        p.probe(c.address)
        p.ward_history(c.address, 0)
    p.refresh_ward_notes()
    assert p.seen[a.address].wards == sorted([b.address, proxy.address])
    assert p._timelocked(p.seen[a.address]) and p._timelocked(p.seen[b.address])
    assert _ward_notes(p, a) == [] and _ward_notes(p, b) == []
    lone = _deploy(w3, *artifacts["WardsEventLike"])                     # a loop with nobody outside it: no timelock there
    lone2 = _deploy(w3, *artifacts["WardsEventLike"])
    for c, other in ((lone, lone2), (lone2, lone)):
        _send(w3, c.functions.rely(other.address))
        _send(w3, c.functions.deny(deployer))
    q = Prober(w3)
    for c in (lone, lone2):
        q.probe(c.address)
        q.ward_history(c.address, 0)
    q.refresh_ward_notes()
    assert not q._timelocked(q.seen[lone.address])
    assert _ward_notes(q, lone) == [f"ward is {lone2.address} with no recognised timelock in between"]
    _send(w3, b.functions.rely(key))                                     # a key on one side of the first loop reaches both
    r = Prober(w3)
    for c in (a, b):
        r.probe(c.address)
        r.ward_history(c.address, 0)
    r.refresh_ward_notes()
    assert not r._timelocked(r.seen[a.address])
    assert _ward_notes(r, a) == [f"ward is {b.address} with no recognised timelock in between"]
    assert f"ward is an EOA {key}: no timelock or multisig on-chain" in _ward_notes(r, b)


def test_ward_findings_do_not_depend_on_the_order_of_the_replays(anvil, artifacts):  # noqa: F811
    """`upper` has one ward, `lower`. Whether that is worth a finding depends on lower's own wards. Before lower is
    replayed the probe knows one of them, the pause proxy it tests for, which sits behind a timelock; the replay then
    finds a plain key beside it. Replayed before or after upper, the finding on upper has to come out the same."""
    from ownerwatch.probe import SKY_PAUSE_PROXY
    w3 = anvil
    deployer, key = w3.eth.accounts[0], w3.eth.accounts[5]
    snap = w3.provider.make_request("evm_snapshot", [])["result"]       # the pause proxy's address is given code: undone below
    try:
        pause = _deploy(w3, *artifacts["DSPauseLike"])
        proxy_abi = artifacts["PauseProxyLike"][0]
        w3.provider.make_request("anvil_setCode", [SKY_PAUSE_PROXY, w3.eth.get_code(_deploy(w3, *artifacts["PauseProxyLike"]).address).hex()])
        _send(w3, w3.eth.contract(address=SKY_PAUSE_PROXY, abi=proxy_abi).functions.setOwner(pause.address))
        upper, lower = _deploy(w3, *artifacts["WardsEventLike"]), _deploy(w3, *artifacts["WardsEventLike"])
        _send(w3, upper.functions.rely(lower.address))
        _send(w3, upper.functions.deny(deployer))
        _send(w3, lower.functions.rely(SKY_PAUSE_PROXY))
        _send(w3, lower.functions.deny(deployer))

        def findings(order, refresh=True):
            p = Prober(w3)
            for c in order:
                p.probe(c.address)
                p.ward_history(c.address, 0)
            if refresh:
                p.refresh_ward_notes()
            return _ward_notes(p, upper)

        assert findings((upper, lower)) == findings((lower, upper)) == []      # lower answers only to the timelocked proxy
        _send(w3, lower.functions.rely(key))
        finding = [f"ward is {lower.address} with no recognised timelock in between"]
        assert findings((upper, lower)) == findings((lower, upper)) == finding
        # what the last pass is for: upper was written up while lower still looked timelocked
        assert findings((upper, lower), refresh=False) == [] and findings((lower, upper), refresh=False) == finding
    finally:
        w3.provider.make_request("evm_revert", [snap])


def test_a_named_power_can_point_at_any_getter_and_needs_a_real_one(anvil, artifacts):  # noqa: F811
    """The file names the getter, the check calls it: a role ownerwatch has never heard of is still checkable."""
    w3 = anvil
    c = _deploy(w3, *artifacts["CurveAdminLike"])
    _send(w3, c.functions.set(w3.eth.accounts[3], w3.eth.accounts[4]))
    d = draft(w3, [c.address], "T")
    power = next(p for p in d["powers"] if p["getter"] == "dao()")
    power["getter"] = "emergency()"                        # points at the other getter: the declared holder is wrong for it
    assert any(r["id"] == power["powerId"] and r["status"] == "mismatch" for r in Checker(w3).check(d)["results"])
    power["getter"] = "dao() or 1=1"
    [r] = [r for r in Checker(w3).check(d)["results"] if r["id"] == power["powerId"]]
    assert r["status"] == "unverifiable" and "needs a getter" in r["detail"]


# ---- "immutable" as a claim the chain can refute

def _immutable(w3, d):
    d["components"][0]["immutable"] = True
    d["protocol"]["manifestHash"] = manifest_hash(d)
    [r] = [r for r in Checker(w3).check(d)["results"] if r["record"] == "component" and r["id"] == d["components"][0]["componentId"]]
    return r


def test_immutable_is_confirmed_on_plain_code_with_an_owner(anvil, artifacts):  # noqa: F811
    """Immutable is about the code. A contract with an owner and nothing that can replace its code passes."""
    w3 = anvil
    own = _deploy(w3, *artifacts["SettableOwner"])
    r = _immutable(w3, draft(w3, [own.address], "T"))
    assert r["status"] == "ok" and "no delegatecall in the code" in r["detail"]
    d = draft(w3, [own.address], "T", assert_immutable=True)
    assert d["components"][0]["immutable"] is True and Checker(w3).check(d)["summary"]["mismatch"] == 0


def test_immutable_is_refuted_by_every_upgrade_vector(anvil, artifacts, uups):  # noqa: F811
    w3, proxy, impl = uups
    r = _immutable(w3, draft(w3, [proxy.address], "T"))
    assert r["status"] == "mismatch" and "an implementation behind a proxy slot" in r["detail"] and "declared both immutable and upgradeable" in r["detail"]
    logic = _deploy(w3, *artifacts["SettableOwner"])
    swap = _deploy(w3, *artifacts["TargetProxyLike"])
    _send(w3, swap.functions.setTarget(logic.address))
    assert "a logic contract swapped through setTarget(address)" in _immutable(w3, draft(w3, [swap.address], "T"))["detail"]
    dia = _deploy(w3, *artifacts["DiamondLike"])
    assert "a diamondCut facet" in _immutable(w3, draft(w3, [dia.address], "T"))["detail"]
    entry = _deploy(w3, *artifacts["Admin"])                 # no proxy slot, but upgradeTo(address) is in its code
    r = _immutable(w3, draft(w3, [entry.address], "T"))
    assert r["status"] == "mismatch" and "an upgrade entry point in the code (upgradeTo(address))" in r["detail"]
    redirect = _deploy(w3, *artifacts["DeprecatableLike"])      # code that never changes but can forward everything elsewhere
    r = _immutable(w3, draft(w3, [redirect.address], "T"))
    assert r["status"] == "mismatch" and "a redirect to another contract through deprecate(address)" in r["detail"]
    for target in (proxy, swap, dia, entry, redirect):       # and a draft never asserts it there
        assert "immutable" not in draft(w3, [target.address], "T", assert_immutable=True)["components"][0]


def test_immutable_is_not_confirmed_when_the_code_delegates(anvil, artifacts):  # noqa: F811
    """Fail closed: a delegatecall outside every pattern the probe knows may be an upgrade path. Not a mismatch, never ok."""
    w3 = anvil
    lib = _deploy(w3, *artifacts["DelegatingLike"])
    r = _immutable(w3, draft(w3, [lib.address], "T"))
    assert r["status"] == "unverifiable" and "DELEGATECALL outside any recognised proxy pattern" in r["detail"]
    assert "immutable" not in draft(w3, [lib.address], "T", assert_immutable=True)["components"][0]


def test_a_clone_is_as_immutable_as_its_target(anvil, artifacts):  # noqa: F811
    w3 = anvil
    maker = _deploy(w3, *artifacts["CloneMaker"])
    fixed = _deploy(w3, *artifacts["SettableOwner"])
    _send(w3, maker.functions.clone(fixed.address))
    clone = maker.functions.last().call()
    r = _immutable(w3, draft(w3, [clone], "T"))
    assert r["status"] == "ok" and "EIP-1167 clone" in r["detail"]
    w3.eth.default_block = "latest"                     # the check above pinned the provider to its block
    delegating = _deploy(w3, *artifacts["DelegatingLike"])
    _send(w3, maker.functions.clone(delegating.address))
    r = _immutable(w3, draft(w3, [maker.functions.last().call()], "T"))
    assert r["status"] == "unverifiable" and "clone target" in r["detail"]


def test_delegatecall_is_read_as_an_instruction_not_as_a_byte():
    from ownerwatch.disclosure import _delegates
    assert _delegates(bytes.fromhex("6000f4")) is True                       # PUSH1 00, DELEGATECALL
    assert _delegates(bytes.fromhex("60f400")) is False                      # 0xf4 is the PUSH1 argument
    assert _delegates(bytes.fromhex("7f" + "f4" * 32 + "00")) is False       # inside PUSH32 data
    meta = bytes([0xA2]) + bytes([0xF4]) * 10
    assert _delegates(bytes.fromhex("6000") + meta + len(meta).to_bytes(2, "big")) is False     # in the metadata trailer


# ---- a role with no getter still has a name

def test_role_names_come_from_the_verified_source_when_there_is_no_getter(anvil, artifacts, monkeypatch):  # noqa: F811
    from ownerwatch import decode
    w3 = anvil
    rl = _deploy(w3, *artifacts["RoleLog"])
    pause = Web3.keccak(text="PAUSE_ROLE")
    _send(w3, rl.functions.grantRole(pause, w3.eth.accounts[3]))
    # verified, but PAUSE_ROLE is a private constant: the ABI has no getter for it, the source has the string
    monkeypatch.setattr(decode, "verified_abi", lambda chain, a: [{"type": "function", "name": "x", "inputs": [], "outputs": []}])
    monkeypatch.setattr(decode, "verified_keccak_literals", lambda chain, a: ["PAUSE_ROLE", "Permit(address owner,uint256 value)"])
    names = Prober(w3).role_names(rl.address)
    assert names == {"0x" + bytes(pause).hex(): "PAUSE_ROLE"}        # an EIP-712 type string is not a role name
    d = draft(w3, [rl.address], "T", **REPLAY)
    assert "PAUSE_ROLE" in {p["role"] for p in d["powers"]}
    assert Checker(w3, **REPLAY).check(d)["undisclosed"] == []


def test_keccak_literals_are_read_from_source(monkeypatch):
    from ownerwatch import decode

    class R:
        status_code = 200

        @staticmethod
        def json():
            return {"sources": {"A.sol": {"content": 'bytes32 private constant PAUSE_ROLE = keccak256("PAUSE_ROLE");\n'
                                                     'bytes32 constant X = keccak256(bytes("ASSET_PROTECTION_ROLE"));\n'
                                                     'keccak256(abi.encode(a, b)); keccak256("");'}}}
    monkeypatch.setattr(decode.requests, "get", lambda *a, **k: R())
    decode._literal_cache.clear()
    assert decode.verified_keccak_literals(1, "0x" + "11" * 20) == ["ASSET_PROTECTION_ROLE", "PAUSE_ROLE"]
    decode._literal_cache.clear()
