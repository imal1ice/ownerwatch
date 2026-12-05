from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import sys
from pathlib import Path

import requests
from web3 import Web3
from web3.exceptions import Web3Exception

from . import __version__
from .alerts import Dispatcher, redact
from .config import load_all
from .events import CATALOG, NOTE_SPECS, VARIANTS
from .watcher import Watcher, build_watchers

NO_FOOTER_ENV = "OWNERWATCH_NO_FOOTER"
# A short, price-free pointer appended to the --markdown probe report (not the terse or JSON output).
# Set OWNERWATCH_NO_FOOTER=1 to suppress it.
FOOTER_BODY = (
    "ownerwatch is free and MIT-licensed. For a full written control-audit of a protocol \u2014 every admin path "
    "proven from chain state at a pinned block \u2014 or continuous monitoring that alerts on any owner, role or "
    "implementation change, see \"Work with me\": https://github.com/imal1ice/ownerwatch"
)
FOOTER = "\n\n---\n" + FOOTER_BODY

# Written by `disclosure init` into .github/workflows/; keeps the disclosure honest in CI and emits a badge.
DISCLOSURE_WORKFLOW = """# Keep your ERC-8241 control disclosure honest in CI and emit a live status badge.
# Written by `ownerwatch disclosure init`. Review erc-8241.json, then commit both files.
name: control-disclosure
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 */6 * * *"
jobs:
  disclosure:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: imal1ice/ownerwatch-action@v1
        with:
          disclosure: erc-8241.json
          rpc: ${{ secrets.RPC_URL }}   # any endpoint that serves eth_call
          badge: badge.json
          version: "%%VERSION%%"             # the ownerwatch that drafted erc-8241.json; raise it when you re-draft with a newer one
          fail-on-drift: false          # keep CI green; the badge still reddens on drift
""".replace("%%VERSION%%", __version__)     # CI checks the file with the version that wrote it: an older checker does not
                                            # know record kinds a newer draft uses, and can read a correct file as wrong

# When the report found a critical control gap, the footer opens by naming the risk class the reader just saw,
# instead of the generic pointer. Price-free and jurisdiction-first (same "Work with me" link); most severe first.
_SEVERITY_LEADS = [
    ("eoa", "This report found an admin or upgrade path held by a single externally-owned key: one key, with no "
            "on-chain check, can change the contract."),
    ("no-delay", "This report found a privileged path with no enforced timelock: an owner, upgrade or role change "
                 "takes effect immediately, with no on-chain window to react."),
    ("1-of-n", "This report found a 1-of-N multisig on an admin path: a single signer is enough to exercise it."),
    ("module-bypass", "This report found a Safe module that can act without the signers, bypassing the multisig."),
]


def _top_risk_class(prober) -> str | None:
    """The most severe critical control-risk class among the report's findings, or None.

    Keyed on the exact note strings ownerwatch.probe emits (AccessManager notes are repeated per target, so
    they are excluded, as in the report's Findings section)."""
    if prober is None:
        return None
    notes = [note for n in prober.seen.values() for note in n.notes if not note.startswith("AccessManager 0x")]

    def has(*subs: str) -> bool:
        return any(any(s in note for s in subs) for note in notes)

    if has("EOA"):  # an EOA owner, admin, proposer or sole executor on a control path
        return "eoa"
    # a privileged path with no enforced delay (a zero-delay timelock, or a core role / owner with no timelock)
    if has("timelock delay is 0", "no timelock or multisig on-chain", "no multisig on-chain", "with no timelock"):
        return "no-delay"
    if has("1-of-N Safe", "1-of-N multisig"):
        return "1-of-n"
    if has("can execute without the signers"):
        return "module-bypass"
    return None


def _footer(prober=None) -> str:
    """The --markdown report footer, unless OWNERWATCH_NO_FOOTER is set truthy. With a prober, the footer names
    the most severe control-risk class the report found (idea: hit the highest-intent moment, price-free)."""
    if os.environ.get(NO_FOOTER_ENV, "").strip().lower() in ("1", "true", "yes", "on"):
        return ""
    cls = _top_risk_class(prober)
    if cls is not None:
        return "\n\n---\n" + dict(_SEVERITY_LEADS)[cls] + "\n\n" + FOOTER_BODY
    return FOOTER


def _rpc_hint(e: Exception) -> str:
    """What to do about a failed read. An endpoint that answers but refuses the pace is a different problem from one
    that does not serve eth_call, and the advice differs."""
    text = str(e).lower()
    if "429" in text or "too many requests" in text or "rate limit" in text:
        return ("this RPC is refusing requests for now (a rate limit, common on keyless endpoints): wait a minute and "
                "run it again, or pass --rpc (probe_rpc_url in a config) with another endpoint")
    return "set probe_rpc_url in the config or pass --rpc with an RPC that serves eth_call"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ownerwatch", description="Alert when an EVM contract's admin surface changes.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="poll forever and alert")
    r.add_argument("--config", default="config.yaml")
    r.add_argument("--once", action="store_true", help="scan once and exit (for cron)")
    b = sub.add_parser("backfill", help="scan a historical block range and print alerts (also to jsonl_path, never to webhooks)")
    b.add_argument("--config", default="config.yaml")
    b.add_argument("--from-block", type=int, required=True)
    b.add_argument("--to-block", type=int, required=True)
    b.add_argument("--chain", default=None, help="chain_name to backfill when the config has several chains")
    sub.add_parser("events", help="list the events in the catalog")
    va = sub.add_parser("validate", help="check a config file and print what it would watch")
    va.add_argument("--config", default="config.yaml")
    ta = sub.add_parser("test-alert", help="send a test alert through every configured sink")
    ta.add_argument("--config", default="config.yaml")
    h = sub.add_parser("hosted", help="run watchers for every address with an active on-chain subscription")
    h.add_argument("--rpc", required=True, help="RPC of the chain the Subscriptions contract lives on")
    h.add_argument("--subscriptions", required=True, help="Subscriptions contract address")
    h.add_argument("--configs", default="configs", help="directory of <customer-address>.yaml files")
    h.add_argument("--check-interval", type=int, default=60)
    h.add_argument("--allow-private-urls", action="store_true", help="let customer configs use private and loopback URLs (local test chains only)")
    pr = sub.add_parser("probe", help="inspect the admin surface of addresses and suggest a config")
    pr.add_argument("addresses", nargs="*")
    pr.add_argument("--rpc", default=None)
    pr.add_argument("--config", default=None, help="probe every contract and Safe listed in this config (per chain)")
    pr.add_argument("--chain-name", default=None, help="name used in reports and configs (default: inferred from the RPC chain id)")
    pr.add_argument("--safe-chain", default=None, help="Safe Tx Service key (eth, base, arb1, oeth, ...) to add safes: entries")
    pr.add_argument("--label", default="Protocol")
    pr.add_argument("--yaml", action="store_true", help="print only the suggested config")
    pr.add_argument("--markdown", action="store_true", help="print a short admin-surface report in markdown")
    pr.add_argument("--json", action="store_true", help="print the probed nodes as JSON")
    pr.add_argument("--foundry", action="store_true",
                    help="print a Foundry test (AdminSurface.t.sol) pinning what the probe read; on a fork, forge test fails when it drifts")
    pr.add_argument("--prove", action="store_true",
                    help="prove each finding with an eth_call simulation at the pinned block: the privileged call succeeds "
                         "from the holder and reverts from a stranger (eth_call only, nothing is sent)")
    pr.add_argument("--roles-from-logs", action="store_true",
                    help="replay RoleGranted/RoleRevoked logs to list every current role holder, and rely / deny logs to list "
                         "every Maker-style ward (needs an RPC with log history)")
    pr.add_argument("--from-block", type=int, default=None,
                    help="with --roles-from-logs: first block to scan (default: creation block from Sourcify or a code search)")
    pr.add_argument("--role-candidates", default="",
                    help="comma-separated addresses to test for AccessControl roles without probing them as targets "
                         "(the protocol's Safes and keys from docs or other chains)")
    pr.add_argument("--logs-rpc", default=None,
                    help="with --roles-from-logs: RPC used only for eth_getLogs, e.g. https://mainnet.gateway.tenderly.co (full history, large blocks per call)")
    co = sub.add_parser("collateral", help="who can mint, upgrade or pause the collateral behind a Morpho vault (V1 or V2), ranked by allocation")
    co.add_argument("vault", help="MetaMorpho V1 or Morpho Vault V2 address")
    co.add_argument("--rpc", required=True)
    co.add_argument("--block", type=int, default=None, help="pin every read to this block (default: 5 blocks behind the head)")
    co.add_argument("--markdown", action="store_true", help="print the report in Markdown")
    co.add_argument("--json", action="store_true", help="print the report as a machine-readable JSON object (for dashboards or a feed)")
    co.add_argument("--yaml", action="store_true",
                    help="print a config that watches every collateral token, its controllers and oracles (after the report with --markdown)")
    co.add_argument("--roles-from-logs", action="store_true",
                    help="replay RoleGranted/RoleRevoked logs up to the pinned block for each collateral token (needs an RPC with log history)")
    co.add_argument("--logs-rpc", default=None, help="with --roles-from-logs: RPC used only for eth_getLogs")
    ds = sub.add_parser("disclosure", help="ERC-8241 control disclosures: draft one from chain state, or check one against it")
    dsub = ds.add_subparsers(dest="dcmd", required=True)
    dd = dsub.add_parser("draft", help="write a starting ERC-8241 disclosure (JSON) for these addresses")
    dd.add_argument("addresses", nargs="+")
    dd.add_argument("--rpc", required=True)
    dd.add_argument("--name", default="Protocol")
    dd.add_argument("--no-roles-from-logs", dest="roles_from_logs", action="store_false",
                    help="only test common roles on named addresses instead of replaying every role grant")
    dd.add_argument("--logs-rpc", default=None, help="RPC for eth_getLogs (default: a public full-history gateway, else --rpc)")
    dd.add_argument("--from-block", type=int, default=None, help="first block of the role replay (default: creation block)")
    dd.add_argument("--block", type=int, default=None, help="read at this block (default: latest)")
    dd.add_argument("--no-expand-timelocks", dest="expand_timelocks", action="store_false",
                    help="leave each timelock as a node with its delay only, instead of declaring it as a component with "
                         "who can schedule, execute and cancel on it")
    dd.add_argument("--previous", metavar="OLD", help="the version this draft follows: keep that file as it is when nothing but the "
                                                       "block changed, otherwise give the draft the next nonce")
    dd.add_argument("--assert-immutable", action="store_true",
                    help="write immutable: true on each component whose code shows no upgrade vector (the check then tests the claim)")
    dd.add_argument("--signers", action="store_true",
                    help="list each multisig's signer addresses on its node (controllers); check then fails when a signer changes")
    dc = dsub.add_parser("check", help="check an ERC-8241 disclosure (JSON) against chain state; exit 1 on any mismatch or undisclosed power")
    dc.add_argument("file")
    dc.add_argument("--rpc", required=True)
    dc.add_argument("--no-roles-from-logs", dest="roles_from_logs", action="store_false",
                    help="only test common roles on named addresses instead of replaying every role grant")
    dc.add_argument("--logs-rpc", default=None, help="RPC for eth_getLogs (default: a public full-history gateway, else --rpc)")
    dc.add_argument("--from-block", type=int, default=None, help="first block of the role replay (default: creation block)")
    dc.add_argument("--block", type=int, default=None, help="pin every read to this block (default: latest)")
    dc.add_argument("--json", action="store_true", help="print the full report as JSON")
    dc.add_argument("--previous", metavar="OLD", help="the version before this one: also report what changed, and fail when the "
                                                       "file changed but the nonce did not increase")
    dc.add_argument("--strict", action="store_true",
                    help="also exit 1 when the disclosure leans on a timelock it does not declare as a component (out of scope)")
    dc.add_argument("--badge", metavar="PATH", help="also write a shields.io endpoint-badge JSON (control disclosure: verified / N issues) to PATH")
    df = dsub.add_parser("diff", help="what changed between two versions of a disclosure, and whether the nonce kept up; "
                                      "reads no chain; exit 1 when the nonce rule is broken")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", action="store_true", help="print the diff as JSON")
    di = dsub.add_parser("init", help="scaffold the whole flow in one step: draft the disclosure, write a CI workflow that checks it and emits a status badge, and print the README snippet")
    di.add_argument("addresses", nargs="+")
    di.add_argument("--rpc", required=True)
    di.add_argument("--name", default="Protocol")
    di.add_argument("--dir", default=".", help="directory to write erc-8241.json and .github/workflows/control-disclosure.yml into (default: .)")
    di.add_argument("--no-roles-from-logs", dest="roles_from_logs", action="store_false",
                    help="only test common roles on named addresses instead of replaying every role grant")
    di.add_argument("--logs-rpc", default=None, help="RPC for eth_getLogs (default: a public full-history gateway, else --rpc)")
    di.add_argument("--from-block", type=int, default=None, help="first block of the role replay (default: creation block)")
    di.add_argument("--block", type=int, default=None, help="read at this block (default: latest)")
    di.add_argument("--no-expand-timelocks", dest="expand_timelocks", action="store_false",
                    help="leave each timelock as a node with its delay only, instead of declaring it as a component")
    di.add_argument("--signers", action="store_true", help="list each multisig's signer addresses on its node (controllers)")
    a = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)

    if a.cmd == "disclosure" and a.dcmd == "diff":
        from .disclosure import diff, render_diff
        try:
            dd = diff(json.loads(Path(a.old).read_text()), json.loads(Path(a.new).read_text()))
        except (OSError, ValueError) as e:
            print(f"error: could not read the disclosure files: {e}", file=sys.stderr)
            return 2
        print(json.dumps(dd, indent=2) if a.json else render_diff(dd))
        return 1 if dd["nonceRule"] == "violated" else 0

    if a.cmd == "disclosure":
        from .disclosure import Checker, draft, render
        from .probe import make_w3
        w3 = make_w3(a.rpc)
        logs_w3 = make_w3(a.logs_rpc, 60) if a.logs_rpc else None
        opts = dict(roles_from_logs=a.roles_from_logs, logs_w3=logs_w3, from_block=a.from_block)
        try:
            if a.dcmd == "draft":
                d = draft(w3, a.addresses, a.name, a.block, expand_timelocks=a.expand_timelocks, signers=a.signers,
                          assert_immutable=a.assert_immutable, **opts)
                if a.previous:
                    from .disclosure import next_version
                    previous = json.loads(Path(a.previous).read_text())
                    d = next_version(d, previous)
                    print(f"unchanged since nonce {previous.get('nonce')}: the previous version stands" if d is previous
                          else f"changed since nonce {previous.get('nonce')}: this draft is nonce {d.get('nonce')}", file=sys.stderr)
                print(json.dumps(d, indent=2))
                return 0
            if a.dcmd == "init":
                base = Path(a.dir)
                # chain read first; files written only on success
                discl = draft(w3, a.addresses, a.name, a.block, expand_timelocks=a.expand_timelocks, signers=a.signers, **opts)
                disc_path = base / "erc-8241.json"
                disc_path.write_text(json.dumps(discl, indent=2))
                wf_path = base / ".github" / "workflows" / "control-disclosure.yml"
                wf_path.parent.mkdir(parents=True, exist_ok=True)
                wf_path.write_text(DISCLOSURE_WORKFLOW)
                print(
                    f"Wrote {disc_path} and {wf_path}.\n\n"
                    "Next:\n"
                    f"  1. Review {disc_path.name} — it is drafted from chain state as a starting point, not the truth; correct any label and drop anything out of scope.\n"
                    "  2. Set an RPC_URL secret on the repo (any endpoint that serves eth_call).\n"
                    "  3. Commit both files. CI then checks the disclosure against the chain and writes badge.json on every run.\n"
                    "  4. Publish badge.json (commit it, a Pages branch, or an artifact) and add to your README, replacing the URL:\n"
                    "     [![control disclosure](https://img.shields.io/endpoint?url=https://YOURORG.github.io/YOURREPO/badge.json)](erc-8241.json)\n"
                    "  See docs/disclosure-quickstart.md.",
                    file=sys.stderr,
                )
                return 0
            previous = json.loads(Path(a.previous).read_text()) if a.previous else None
            report = Checker(w3, a.block, **opts).check(json.loads(Path(a.file).read_text()), previous)
        except (RuntimeError, ValueError, OSError, requests.RequestException, Web3Exception) as e:
            # a failed read proves nothing either way: exit 2 keeps it apart from exit 1, a real mismatch
            print(f"error: could not read chain state: {redact(e)}", file=sys.stderr)
            return 2
        if getattr(a, "badge", None):
            bad = report["summary"]["mismatch"] + report["summary"]["undisclosed"]
            Path(a.badge).write_text(json.dumps({"schemaVersion": 1, "label": "control disclosure",
                "message": "verified" if bad == 0 else f"{bad} issue" + ("" if bad == 1 else "s"),
                "color": "brightgreen" if bad == 0 else "red"}))
        print(json.dumps(report, indent=2) if a.json else render(report))
        if report["summary"]["mismatch"] or report["summary"]["undisclosed"]:
            return 1
        return 1 if a.strict and report["summary"]["outOfScope"] else 0

    if a.cmd == "collateral":
        from .collateral import NotAVault, build
        from .probe import make_w3
        try:
            rep = build(make_w3(a.rpc), a.vault, a.block, log=lambda m: print(m, file=sys.stderr), roles_from_logs=a.roles_from_logs,
                        logs_w3=make_w3(a.logs_rpc, 60) if a.logs_rpc else None)
        except NotAVault as e:
            print(f"error: {e}. Only MetaMorpho V1 and Morpho Vault V2 are covered.", file=sys.stderr)
            return 2
        except (RuntimeError, ValueError, OSError, requests.RequestException, Web3Exception) as e:
            # the vault itself could not be read: there is no partial report worth printing
            print(f"error: could not read the vault: {redact(e)}", file=sys.stderr)
            return 2
        if a.json:
            print(json.dumps(rep.to_dict(), indent=2))
        elif a.markdown:
            print(rep.markdown())
            if a.yaml:
                print(f"## Watch config\n\n```yaml\n{rep.config(a.rpc)}```")
        elif a.yaml:
            print(rep.config(a.rpc), end="")
        else:
            print(rep.text(), end="")
        # 2: something is missing from the report (a failed read, an unmapped adapter, a gap in the books)
        return 0 if rep.complete else 2

    if a.cmd == "events":
        for s in [*CATALOG, *VARIANTS, *NOTE_SPECS.values()]:
            print(f"{s.severity:8} {s.source:18} {s.signature}")
        return 0

    if a.cmd == "hosted":
        from .hosted import HostedRunner
        HostedRunner(a.rpc, a.subscriptions, a.configs, a.check_interval, a.allow_private_urls).run_forever()
        return 0

    if a.cmd == "probe":
        from .probe import Prober, chain_name_for, describe, make_w3, markdown_report, suggest_config
        rc = 0
        block = None
        if a.foundry and (a.yaml or a.markdown or a.json):
            p.error("--foundry prints a test file; use it without --yaml, --markdown or --json")
        if a.foundry and a.prove:
            p.error("--foundry pins the state it read; --prove adds live simulations: use --prove without --foundry")

        def prober_for(rpc: str) -> Prober:
            """A test pins one block, so with --foundry every read (and the role replay) stops at the block the probe starts at."""
            nonlocal block
            w3 = make_w3(rpc)
            if a.foundry:
                block = w3.eth.block_number
                w3.eth.default_block = block
            return Prober(w3)

        def replay(prober, addresses, logs_w3) -> int:
            """Replay role logs for the targets and every AccessControl contract or AccessManager found above them.
            A failed replay means the holder list is incomplete: said in the report, and a non-zero exit."""
            status, done = 0, set()
            while True:
                todo = [x for x in [*addresses, *prober.seen] if x not in done and prober.seen[x].kind != "eoa"]
                if not todo:
                    prober.refresh_ward_notes()     # findings about wards, once every ward list is in
                    return status
                for x in dict.fromkeys(todo):
                    done.add(x)
                    try:
                        if prober.seen[x].kind == "access-manager" or prober._supports_access_control(x):
                            prober.role_history(x, a.from_block, logs_w3, log=lambda m: print(m, file=sys.stderr), to_block=block)
                    except Exception as e:  # noqa: BLE001
                        print(f"# role history for {x} failed: {redact(e)}", file=sys.stderr)
                        prober.incomplete.append(f"role history for {x} could not be read, so its holders may be incomplete")
                        status = 2
                    try:
                        if prober.seen[x].has_wards:      # Maker-style auth: the contract does not list its wards either
                            prober.ward_history(x, a.from_block, logs_w3, log=lambda m: print(m, file=sys.stderr), to_block=block)
                    except Exception as e:  # noqa: BLE001
                        print(f"# ward history for {x} failed: {redact(e)}", file=sys.stderr)
                        prober.incomplete.append(f"ward history for {x} could not be read, so its wards may be incomplete")
                        status = 2

        def output(prober, chain_name, roots) -> None:
            if a.foundry:
                from .foundry import foundry_test
                print(foundry_test(prober, chain_name, block, roots), end="")
            elif a.markdown:
                print(markdown_report(prober, a.label, chain_name, roots, prove=a.prove) + _footer(prober))
            elif a.json:
                print(json.dumps({"chain": chain_name, "nodes": [dataclasses.asdict(n) for n in prober.seen.values()],
                                  "incomplete": prober.incomplete}, indent=2))

        extra = [Web3.to_checksum_address(x) for x in a.role_candidates.replace(" ", ",").split(",") if x]
        try:
            if a.config:
                # one report per chain, addresses taken from the config
                cfgs_ = load_all(a.config)
                if a.foundry and len(cfgs_) > 1:
                    p.error("--foundry writes one test for one chain: pass a single-chain config or --rpc with addresses")
                for cfg in cfgs_:
                    # --rpc overrides a single-chain config; multi-chain configs use probe_rpc_url per chain
                    rpc = a.rpc if (a.rpc and len(cfgs_) == 1) else (cfg.probe_rpc_url or cfg.rpc_url)
                    prober = prober_for(rpc)
                    name = cfg.chain_name
                    if a.chain_name and len(cfgs_) == 1:
                        name = a.chain_name
                    elif name == "ethereum" and prober.w3.eth.chain_id != 1:    # chain_name left at its default on another chain
                        name = chain_name_for(prober.w3.eth.chain_id)
                    addrs = [c.address for c in cfg.contracts] + [s_.address for s_ in cfg.safes]
                    roots = [prober.probe(x) for x in dict.fromkeys(addrs)]
                    prober.check_roles(list(dict.fromkeys([*prober.seen.keys(), *extra])))
                    if a.roles_from_logs:
                        logs_w3 = make_w3(a.logs_rpc or cfg.rpc_url, 60)
                        rc = max(rc, replay(prober, list(dict.fromkeys(addrs)), logs_w3))
                    if a.prove:
                        prober.prove()
                    if a.markdown or a.json or a.foundry:
                        output(prober, name, roots)
                    else:
                        print(f"# {name}")
                        for n in prober.seen.values():
                            print(describe(n))
                return rc
            if not a.rpc or not a.addresses:
                p.error("probe needs --rpc and at least one address, or --config")
            prober = prober_for(a.rpc)
            if a.chain_name is None:
                a.chain_name = chain_name_for(prober.w3.eth.chain_id)
            roots = [prober.probe(x) for x in a.addresses]
            prober.check_roles(list(dict.fromkeys([*prober.seen.keys(), *extra])))
            if a.roles_from_logs:
                logs_w3 = make_w3(a.logs_rpc, 60) if a.logs_rpc else None
                rc = replay(prober, [r.address for r in roots], logs_w3)
            if a.foundry:
                output(prober, a.chain_name, roots)     # it reads again, at the same block
                return rc
            if a.prove:
                prober.prove()
        except (RuntimeError, ValueError, OSError, requests.RequestException, Web3Exception) as e:
            print(f"error: {redact(e)}\nhint: {_rpc_hint(e)}", file=sys.stderr)
            return 2
        if a.markdown or a.json:
            output(prober, a.chain_name, roots)
            return rc
        if not a.yaml:
            for n in prober.seen.values():
                print(describe(n))
            print("\n# suggested config\n")
        print(suggest_config(prober, a.rpc, a.chain_name, a.safe_chain, a.label))
        return rc

    try:
        cfgs = load_all(a.config)
    except Exception as e:  # noqa: BLE001
        print(f"config error: {e}", file=sys.stderr)
        return 2
    if a.cmd == "validate":
        from .safe import SafeQueueWatcher
        rc = 0
        for cfg in cfgs:
            sinks = [k for k in ("discord_webhook", "slack_webhook", "telegram_bot_token", "webhook_url", "jsonl_path") if getattr(cfg.alerts, k)]
            print(f"{cfg.chain_name}: {len(cfg.contracts)} contracts, {len(cfg.treasuries)} treasuries, {len(cfg.safes)} safes, sinks: {', '.join(sinks) or 'stdout only'}")
            if cfg.custom_events:
                print(f"  custom events: {', '.join(e.name for e in cfg.custom_events)}")
            try:
                w3 = Web3(Web3.HTTPProvider(cfg.rpc_url, request_kwargs={"timeout": 15}))
                chain_id = w3.eth.chain_id
                print(f"  rpc ok, chain id {chain_id}, head {w3.eth.block_number}")
                must_have_code = [(c.label, c.address) for c in cfg.contracts]
                must_have_code += [(k.symbol, k.address) for t in cfg.treasuries for k in t.tokens]
                must_have_code += [(n.label, n.address) for t in cfg.treasuries for n in t.nfts]
                # a Safe entry for another chain's service cannot be checked on this RPC
                must_have_code += [(s_.label, s_.address) for s_ in cfg.safes if SafeQueueWatcher.CHAIN_IDS.get(s_.chain) == chain_id]
                for label, address in must_have_code:
                    if len(w3.eth.get_code(address)) == 0:
                        print(f"  ERROR {label} {address} has no code on this chain")
                        rc = 1
            except Exception as e:  # noqa: BLE001
                print(f"  rpc FAILED: {redact(e)}")
                rc = 1
        return rc
    if a.cmd == "test-alert":
        from .alerts import Alert
        rc = 0
        for cfg in cfgs:
            ok = Dispatcher(cfg.alerts).send(Alert("info", cfg.chain_name, "0x" + "00" * 20, "ownerwatch", "TestAlert", "ownerwatch",
                                                   "test alert: your sinks are wired up", 0, "-"), force=True)
            rc = rc or (0 if ok else 1)
        return rc
    if a.cmd == "backfill":
        if len(cfgs) > 1 and not a.chain:
            p.error("--chain is required for a multi-chain config")
        if a.chain:
            matches = [c for c in cfgs if c.chain_name == a.chain]
            if not matches:
                p.error(f"no chain named {a.chain!r} in config (have: {', '.join(c.chain_name for c in cfgs)})")
            cfg = matches[0]
        else:
            cfg = cfgs[0]
        # history must not page anyone: stdout and the jsonl file only, and the cursor stays where it is
        quiet = dataclasses.replace(cfg.alerts, discord_webhook="", slack_webhook="", telegram_bot_token="", telegram_chat_id="",
                                    webhook_url="", heartbeat_url="", daily_digest=False)
        w = Watcher(cfg, Dispatcher(quiet))
        try:
            n = w.scan_range(a.from_block, a.to_block)
        except Exception as e:  # noqa: BLE001
            print(f"error: could not read blocks {a.from_block}-{a.to_block}: {redact(e)}. "
                  "Backfill needs an RPC that serves old logs; a failed read says nothing about what happened.", file=sys.stderr)
            return 2
        print(f"{n} alerts in blocks {a.from_block}-{a.to_block}", file=sys.stderr)
        return 0
    watchers = build_watchers(cfgs)
    if a.once:
        rc = 0
        for w in watchers:
            try:
                w.poll_once()
            except Exception as e:  # noqa: BLE001  (one dead chain must not stop the others)
                print(f"{w.cfg.chain_name}: poll failed: {redact(e)}", file=sys.stderr)
                rc = 1
        return rc
    if len(watchers) == 1:
        watchers[0].run_forever()
        return 0
    import threading
    threads = [threading.Thread(target=w.run_forever, name=w.cfg.chain_name, daemon=True) for w in watchers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
