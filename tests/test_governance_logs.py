"""Decoding of governance events recorded on Ethereum mainnet (tests/fixtures/governance_logs.json).

Every log here is real: one or more per event type ownerwatch learned for Sky's pause and chief, Lido's
Dual Governance and Emergency Protected Timelock, Rocket Pool's DAOs, CoW's solver allow-list, Gearbox's ACL,
the 0x Settler deployer, Aave Governance V3's cancellation (the Governor event with its id indexed) and Maker-style
ward changes in each layout they are logged in. No node is needed: the decoders only read the log itself."""
import json
from pathlib import Path

import pytest
from hexbytes import HexBytes
from web3 import Web3

from ownerwatch.alerts import Dispatcher
from ownerwatch.config import Alerts, Config, Contract
from ownerwatch.events import ADMIN_TOPICS
from ownerwatch.watcher import Watcher

LOGS = json.loads((Path(__file__).parent / "fixtures" / "governance_logs.json").read_text())


def _log(raw: dict) -> dict:
    return {"address": raw["address"], "topics": [HexBytes(t) for t in raw["topics"]], "data": HexBytes(raw["data"]),
            "blockNumber": raw["blockNumber"], "transactionHash": HexBytes(raw["transactionHash"]), "logIndex": raw["logIndex"],
            # not recorded, and not read by any decoder; web3's process_log still requires them
            "transactionIndex": 0, "blockHash": HexBytes("0x" + "00" * 32)}


@pytest.fixture(scope="module")
def watcher(tmp_path_factory):
    contracts = [Contract(Web3.to_checksum_address(a), "x") for a in {r["address"] for r in LOGS}]
    cfg = Config(rpc_url="unused", contracts=contracts, state_file=str(tmp_path_factory.mktemp("s") / "c.json"),
                 explorer_url="https://etherscan.io")
    return Watcher(cfg, Dispatcher(Alerts()), w3=Web3())


def decoded(watcher, topic_prefix: str):
    raws = [r for r in LOGS if r["topics"][0].startswith(topic_prefix) and r["topics"][0] in ADMIN_TOPICS]
    assert raws, f"no fixture for {topic_prefix}"
    out = []
    for raw in raws:
        lg = _log(raw)
        out.append(watcher._decode_admin(lg))
    assert all(out), f"{topic_prefix} did not decode"
    return out


def test_every_recorded_log_decodes(watcher):
    # the 0x deployer's ERC-721 Transfers are recorded to pin down that they are not watched
    for raw in LOGS:
        if raw["topics"][0].startswith("0xddf252ad"):
            assert raw["topics"][0] not in ADMIN_TOPICS
        else:
            decoded(watcher, raw["topics"][0][:10])


@pytest.mark.parametrize("prefix,event,source,text", [
    ("0x46d2fbbb", "SpellPlotted", "DSPause", "plotted, executable from 2026-"),
    ("0x168ccd67", "SpellExecuted", "DSPause", "executed"),
    ("0x2b07094b", "Lift", "DSChief", "new hat lifted in the chief"),
    ("0x24ae498e", "ProposalSubmitted", "EmergencyProtectedTimelock", "calls"),
    ("0x8b9c2cfe", "ProposalScheduled", "EmergencyProtectedTimelock", "scheduled for execution"),
    ("0x232ce03d", "ProposalSubmitted", "DualGovernance", "Dual Governance proposal"),
    ("0x401dce14", "DualGovernanceStateChanged", "DualGovernance", "Dual Governance state "),
    ("0x3b7c90df", "ProposalExecuted", "RocketDAO", "Rocket Pool DAO proposal"),
    ("0x253b2d54", "ContractUpgraded", "RocketDAO", "upgraded"),
    ("0xf0444472", "UpgradePending", "RocketDAO", "pending"),
    ("0x41f9d09d", "SolverAdded", "GPv2AllowList", "solver added"),
    ("0x640e18a2", "SolverRemoved", "GPv2AllowList", "solver removed"),
    ("0xd400da6c", "UnpausableAdminAdded", "GearboxACL", "unpausable admin added"),
    ("0x1998397e", "UnpausableAdminRemoved", "GearboxACL", "unpausable admin removed"),
    ("0xaa94c583", "Deployed", "SettlerDeployer", "new code deployed for feature"),
    ("0x789cf55b", "ProposalCanceled", "Governor", "proposal 546 cancelled"),      # Aave Governance V3: indexed id
    ("0x65fae35e", "Rely", "Wards", "ward added: 0x"),          # rely(address) logged as an anonymous note
    ("0x9c52a7f1", "Deny", "Wards", "ward removed: 0x"),        # deny(address), the same way
    ("0xdd0e3403", "Rely", "Wards", "ward added: 0x"),          # the Rely(address) event
    ("0x184450df", "Deny", "Wards", "ward removed: 0x"),        # the Deny(address) event
])
def test_event_names_and_messages(watcher, prefix, event, source, text):
    for alert in decoded(watcher, prefix):
        assert (alert.event, alert.source) == (event, source)
        assert text in alert.message
        assert alert.tx_hash.startswith("https://etherscan.io/tx/0x")


def test_an_indexed_execution_is_named_by_its_contract(watcher):
    """ProposalExecuted(uint256 indexed) is one layout for two kinds of contract. Lido's Emergency Protected Timelock
    keeps its name; Aave Governance V3, which emits the same log, is a Governor and not a timelock."""
    by_addr = {a.contract: a for a in decoded(watcher, "0x712ae138")}
    lido = by_addr["0xCE0425301C85c5Ea2A0873A2dEe44d78E02D2316"]
    aave = by_addr["0x9AEE0B04504CeF83A65AC3f0e838D0593BCb2BC7"]
    assert (lido.source, lido.message.startswith("timelock proposal ")) == ("EmergencyProtectedTimelock", True)
    assert (aave.source, aave.message, aave.severity) == ("Governor", "proposal 545 executed", "high")


def test_a_ward_is_read_from_the_calldata_in_every_note_layout(watcher):
    """Two real `rely` notes for the same new ward. The Vat's note has no sender: the ward is topic 1. The Jug's
    (LibNote) has the caller in topic 1 and the ward in topic 2. The calldata in the data names the ward in both."""
    ward = Web3.to_checksum_address("0xbaa65281c2fa2baacb2cb550ba051525a480d3f4")
    notes = {r["address"]: r for r in LOGS if r["topics"][0].startswith("0x65fae35e")}
    vat, jug = notes["0x35D1b3F3D7966A1DFe207aa4514C12a259A0492B"], notes["0x19c0976f590D67707E62397C87829d896Dc0f1F1"]
    assert vat["topics"][1].endswith(ward[2:].lower()) and not jug["topics"][1].endswith(ward[2:].lower())
    for alert in decoded(watcher, "0x65fae35e"):
        assert (alert.severity, alert.message) == ("critical", f"ward added: {ward} can call every auth-gated function")


def test_spell_plot_reads_the_spell_and_eta_from_calldata(watcher):
    [alert] = decoded(watcher, "0x46d2fbbb")
    usr = alert.message.split()[1]
    assert Web3.is_checksum_address(usr)
    assert alert.severity == "high"


def test_dual_governance_states_are_named(watcher):
    for alert in decoded(watcher, "0x401dce14"):
        states = alert.message.removeprefix("Dual Governance state ").split(" -> ")
        assert all(s in {"NotInitialized", "Normal", "VetoSignalling", "VetoSignallingDeactivation", "VetoCooldown", "RageQuit"}
                   for s in states)
