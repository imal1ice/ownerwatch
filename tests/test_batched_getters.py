"""The probe asks a contract its usual getters in one request (Multicall3). These tests hold the batch to the one
rule that makes it safe to use: an answer from the batch is the answer a call of its own would have given."""
import dataclasses
import shutil

import pytest

from ownerwatch.probe import GAS_CANARY, MODEXP, Prober, _sel
from tests.test_watcher import _deploy, anvil, artifacts  # noqa: F401  (fixtures)

pytestmark = pytest.mark.skipif(shutil.which("anvil") is None or shutil.which("forge") is None, reason="foundry not installed")

KINDS = ("Admin", "SettableOwner", "MultisigLike", "LegacyMultisigLike", "GovernorLike", "GovernorBravoLike", "WardsEventLike",
         "WardsNoteLike", "CatchAll", "JunkGetters", "RoleTimelockLike", "DiamondLike", "TwoStepOwnable", "NominatedOwnable",
         "AccessControlLike", "DSPauseLike", "LegacyTimelock", "GasBurnerLike")


def _count_posts(monkeypatch):
    """Count the HTTP requests web3 sends."""
    import requests
    seen = {"n": 0}
    real = requests.Session.post

    def counting(self, *a, **k):
        seen["n"] += 1
        return real(self, *a, **k)

    monkeypatch.setattr(requests.Session, "post", counting)
    return seen


def _nodes(p):
    return {a: dataclasses.asdict(n) for a, n in p.seen.items()}


def test_a_batched_probe_reads_what_single_calls_read(anvil, artifacts, monkeypatch):  # noqa: F811
    w3 = anvil
    if Prober(w3)._mc is None:
        pytest.skip("no Multicall3 on this chain (OWNERWATCH_TEST_NO_MULTICALL)")
    deployed = [(kind, _deploy(w3, *artifacts[kind])) for kind in KINDS]
    seen = _count_posts(monkeypatch)
    batched_requests = single_requests = 0
    for kind, c in deployed:
        start = seen["n"]
        batched = Prober(w3)
        batched.probe(c.address)
        mid = seen["n"]
        single = Prober(w3)
        single._prefetch = lambda address: None
        single.probe(c.address)
        assert _nodes(batched) == _nodes(single), kind
        assert batched._answers == {}                    # nothing kept once the probe is over
        batched_requests += mid - start
        single_requests += seen["n"] - mid
    assert 0 < batched_requests * 2 < single_requests, (batched_requests, single_requests)


def test_a_contract_that_burns_all_its_gas_does_not_hide_a_getter(anvil, artifacts):  # noqa: F811
    """A batch shares one gas allowance. A contract that answers an unknown selector with an invalid opcode burns it,
    and the getters after it fail for want of gas: read plainly, the batch says this contract has no dao(). The last
    call of the batch is a gas canary; when it has not run, the batch is discarded and each getter asked on its own."""
    w3 = anvil
    p = Prober(w3)
    if p._mc is None:
        pytest.skip("no Multicall3 on this chain (OWNERWATCH_TEST_NO_MULTICALL)")
    c = _deploy(w3, *artifacts["GasBurnerLike"])
    sels = list(p._getters)
    # without a canary: one getter the contract does not have burns the allowance, and the batch comes back saying
    # there is no dao() either
    res = p._mc.functions.aggregate3([(c.address, True, _sel("owner()")), (c.address, True, _sel("dao()"))]).call()
    assert [r[0] for r in res] == [False, False]
    assert p._addr(c.address, "dao()") == w3.eth.accounts[0]        # asked on its own, it answers
    # with the canary last, the same batch is not believed: the canary did not run, or the request ran dry before it
    try:
        guarded = p._mc.functions.aggregate3([(c.address, True, _sel("owner()")), (c.address, True, _sel("dao()")),
                                              (MODEXP, True, GAS_CANARY)]).call()
        assert not guarded[-1][0]
    except Exception:  # noqa: BLE001
        pass
    p._prefetch(c.address)
    assert c.address not in p._answers                      # discarded
    assert p.probe(c.address).dao == w3.eth.accounts[0]
    # on a contract that burns nothing the canary runs, and its 512 bytes are what marks the batch as usable
    plain = _deploy(w3, *artifacts["SettableOwner"])
    ok = p._mc.functions.aggregate3([(plain.address, True, s) for s in sels] + [(MODEXP, True, GAS_CANARY)]).call()
    assert ok[-1][0] and len(ok[-1][1]) == 512


def test_an_endpoint_that_cannot_run_the_canary_is_not_asked_again(anvil, artifacts, monkeypatch):  # noqa: F811
    """Where eth_call is capped below the canary's price, every batch would be sent and thrown away. After three with
    none usable, the probe stops sending them; one that worked keeps them going whatever comes later."""
    w3 = anvil
    p = Prober(w3)
    if p._mc is None:
        pytest.skip("no Multicall3 on this chain (OWNERWATCH_TEST_NO_MULTICALL)")
    burners = [_deploy(w3, *artifacts["GasBurnerLike"]) for _ in range(4)]
    for c in burners[:3]:
        p._prefetch(c.address)
    assert p._batches == [0, 3]
    sent = _count_posts(monkeypatch)
    p._prefetch(burners[3].address)
    assert sent["n"] == 0 and p._batches == [0, 3]
    q = Prober(w3)
    q._prefetch(_deploy(w3, *artifacts["SettableOwner"]).address)
    for c in burners:
        q._prefetch(c.address)
    assert q._batches == [1, 4]


def test_batched_answers_end_with_the_probe(anvil, artifacts):  # noqa: F811
    """The batch is a way to probe one contract in fewer requests, not a cache: whatever reads the contract after its
    probe (a check, a simulation, a later run of the same Prober) asks the chain."""
    w3 = anvil
    a0, a1 = w3.eth.accounts[:2]
    c = _deploy(w3, *artifacts["SettableOwner"])
    p = Prober(w3)
    assert p.probe(c.address).owner == a0 and p._answers == {}
    w3.eth.wait_for_transaction_receipt(c.functions.setOwner(a1).transact({"from": a0}))
    assert p._addr(c.address, "owner()") == a1
    assert Prober(w3).probe(c.address).owner == a1


def test_a_getter_outside_the_head_start_joins_the_batch(anvil, artifacts):  # noqa: F811
    w3 = anvil
    p = Prober(w3)
    c = _deploy(w3, *artifacts["SettableOwner"])
    assert _sel("somethingElse()") not in p._getters
    assert p._call(c.address, "somethingElse()") is None
    assert _sel("somethingElse()") in p._getters              # asked with the rest, of the next contract
