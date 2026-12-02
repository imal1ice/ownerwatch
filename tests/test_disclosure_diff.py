"""Two versions of a disclosure: what changed, and whether the nonce kept up. No chain is read for the diff itself."""
import copy
import json
import shutil

import pytest

from ownerwatch.cli import main
from ownerwatch.disclosure import Checker, diff, draft, manifest_hash, render_diff

BASE = {
    "standard": "ERC-8241", "standardVersion": "core-draft", "protocol": {"name": "T", "chainId": 1}, "nonce": 3, "observedAtBlock": 100,
    "scope": {"components": ["c1", "c2"], "assets": [], "exclusions": [], "assumptions": []},
    "nodes": [{"nodeId": "safe", "type": "MULTISIG", "address": "0x" + "11" * 20, "threshold": 5, "controllerCount": 9},
              {"nodeId": "eoa", "type": "EOA", "address": "0x" + "22" * 20}],
    "components": [{"componentId": "c1", "address": "0x" + "33" * 20, "nodeId": "n1", "type": "contract", "upgradeable": False},
                   {"componentId": "c2", "address": "0x" + "44" * 20, "nodeId": "n2", "type": "contract", "upgradeable": False}],
    "powers": [{"powerId": "own-c1", "kind": "OWNERSHIP", "enabled": True, "target": "c1", "controllerNodeId": "safe"}],
    "edges": [],
}


def _v(**edits):
    d = copy.deepcopy(BASE)
    for path, value in edits.items():
        cur = d
        *head, last = path.split("__")
        for k in head:
            cur = cur[int(k)] if k.isdigit() else cur[k]
        cur[int(last) if last.isdigit() else last] = value
    return d


def test_an_unchanged_file_keeps_its_nonce():
    dd = diff(BASE, copy.deepcopy(BASE))
    assert (dd["contentChanged"], dd["nonceRule"], dd["changes"]) == (False, "ok", [])
    assert diff(BASE, _v(nonce=4))["nonceRule"] == "ok"                 # raising it without a change is allowed


def test_a_changed_file_must_raise_the_nonce():
    same = diff(BASE, _v(nodes__0__threshold=4))
    assert same["nonceRule"] == "violated" and "two different files share one nonce" in same["detail"]
    [c] = same["changes"]
    assert (c["record"], c["id"], c["fields"]) == ("node", "safe", {"threshold": [5, 4]})
    assert diff(BASE, _v(nodes__0__threshold=4, nonce=4))["nonceRule"] == "ok"
    assert diff(BASE, _v(nodes__0__threshold=4, nonce=2))["nonceRule"] == "violated"      # it never goes down
    assert diff(BASE, _v(nonce=2))["nonceRule"] == "violated"
    assert diff(BASE, _v(nonce="4"))["nonceRule"] == "unverifiable"


def test_added_and_removed_records_are_listed():
    new = _v(nonce=4)
    new["powers"] = []
    new["nodes"].append({"nodeId": "tl", "type": "TIMELOCK", "address": "0x" + "55" * 20, "delay": 86400})
    dd = diff(BASE, new)
    assert {(c["record"], c["id"], c["change"]) for c in dd["changes"]} == {("power", "own-c1", "removed"), ("node", "tl", "added")}
    text = render_diff(dd)
    assert "REMOVED  power own-c1" in text and "ADDED    node tl" in text and "NONCE    ok" in text


def test_a_narrower_scope_is_called_out():
    """Dropping a component from scope, or adding an exclusion, changes what "complete" covers without touching any
    declared control path."""
    new = _v(nonce=4)
    new["scope"]["components"] = ["c1"]
    dd = diff(BASE, new)
    assert dd["scopeNarrowed"] and dd["nonceRule"] == "ok"
    assert "SCOPE    components: removed c2" in render_diff(dd) and "narrower than before" in render_diff(dd)
    new = _v()
    new["scope"]["exclusions"] = ["the bridge"]
    dd = diff(BASE, new)
    assert dd["scopeNarrowed"] and dd["nonceRule"] == "violated"          # and it needs a new nonce like any other change
    wider = _v(nonce=4)
    wider["scope"]["components"] = ["c1", "c2", "c3"]
    assert diff(BASE, wider)["scopeNarrowed"] is False


def test_the_hash_field_is_not_a_change_but_a_new_block_is():
    a, b = copy.deepcopy(BASE), copy.deepcopy(BASE)
    a["protocol"]["manifestHash"], b["protocol"]["manifestHash"] = "0x01", "0x02"
    assert diff(a, b)["contentChanged"] is False
    dd = diff(BASE, _v(observedAtBlock=200))
    assert dd["contentChanged"] and dd["nonceRule"] == "violated"         # a re-observation is a new file: it gets a new nonce


def test_a_redraft_only_gets_a_new_nonce_when_it_says_something_new():
    from ownerwatch.disclosure import next_version
    prev = copy.deepcopy(BASE)
    prev["protocol"]["manifestHash"] = manifest_hash(prev)
    later = _v(observedAtBlock=200, nonce=1)                 # a fresh draft: same control, read at a later block
    assert next_version(later, prev) is prev                 # nothing changed since nonce 3: the old file stands
    changed = _v(observedAtBlock=200, nonce=1, nodes__0__threshold=4)
    out = next_version(changed, prev)
    assert out["nonce"] == 4 and out["observedAtBlock"] == 200
    assert out["protocol"]["manifestHash"] == manifest_hash(out)
    assert diff(prev, out)["nonceRule"] == "ok"


def test_cli_diff_exit_codes(tmp_path, capsys):
    old, same, bumped = tmp_path / "old.json", tmp_path / "same.json", tmp_path / "bumped.json"
    old.write_text(json.dumps(BASE))
    same.write_text(json.dumps(_v(nodes__0__threshold=4)))
    bumped.write_text(json.dumps(_v(nodes__0__threshold=4, nonce=4)))
    assert main(["disclosure", "diff", str(old), str(same)]) == 1
    assert "NONCE    violated" in capsys.readouterr().out
    assert main(["disclosure", "diff", str(old), str(bumped), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["nonceRule"] == "ok"
    assert main(["disclosure", "diff", str(old), str(tmp_path / "missing.json")]) == 2


@pytest.mark.skipif(shutil.which("anvil") is None, reason="foundry not installed")
def test_check_with_a_previous_version_fails_on_a_stale_nonce(tmp_path, capsys):
    from tests.test_watcher import _deploy, _free_port  # noqa: F401
    import subprocess
    import time
    from web3 import Web3
    port = _free_port()
    proc = subprocess.Popen(["anvil", "--port", str(port), "--silent"])
    try:
        w3 = Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}"))
        for _ in range(100):
            try:
                if w3.is_connected():
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.1)
        fixtures = json.loads((__import__("pathlib").Path(__file__).parent / "fixtures" / "out" / "Admin.sol" / "SettableOwner.json").read_text())
        owned = _deploy(w3, fixtures["abi"], fixtures["bytecode"]["object"])
        old = draft(w3, [owned.address], "T")
        w3.eth.wait_for_transaction_receipt(owned.functions.setOwner(w3.eth.accounts[2]).transact({"from": w3.eth.accounts[0]}))
        new = draft(w3, [owned.address], "T")                      # the owner changed; a fresh draft still says nonce 1
        report = Checker(w3).check(new, old)
        [r] = [r for r in report["results"] if (r["record"], r["id"]) == ("protocol", "nonce")]
        assert r["status"] == "mismatch" and report["changes"]["nonceRule"] == "violated"
        assert any(c["record"] == "node" and c["change"] == "added" for c in report["changes"]["changes"])
        new["nonce"] = 2
        new["protocol"]["manifestHash"] = manifest_hash(new)
        report = Checker(w3).check(new, old)
        assert report["summary"]["mismatch"] == 0 and report["changes"]["nonceRule"] == "ok"
        f_old, f_new = tmp_path / "old.json", tmp_path / "new.json"
        f_old.write_text(json.dumps(old))
        f_new.write_text(json.dumps(new))
        rpc = w3.provider.endpoint_uri
        assert main(["disclosure", "check", str(f_new), "--rpc", rpc, "--previous", str(f_old)]) == 0
        assert "Since the previous version:" in capsys.readouterr().out
    finally:
        proc.terminate()
        proc.wait()
