# Changelog

## Unreleased

Prompted by an independent field test of 0.16.0 [posted in the ERC-8241 discussion](https://ethereum-magicians.org/t/erc-8241-protocol-control-disclosure/28343/20): a disclosure could check clean while the file said nothing about who holds the roles on the timelock guarding every upgrade.

- `disclosure draft` declares every timelock in the control graph as a component, with whoever can schedule, execute and cancel on it as powers (for a Compound-style timelock, its `admin()`). Before, a timelock was a node carrying only its delay, and completeness is computed over declared components, so a draft checked clean with `undisclosed 0` while a single key was the only proposer, executor and canceller. A role granted to the zero address (an open executor) is declared as held by `anyone`. `--no-expand-timelocks` keeps the old shape.
- `disclosure check` lists each timelock the disclosure names as a node but does not declare as a component as `OUT OF SCOPE`, with the role holders the chain shows on it, and counts them in `summary.outOfScope`. It is a note: the exit code is unchanged, so existing disclosures keep passing. `--strict` exits 1 on it.
- `disclosure draft` declares what is attached to each multisig: every enabled Safe module as a `MODULE_OF` edge (and the modules of a Zodiac modifier such as a Delay), and the transaction guard as `GUARD_OF`. `disclosure check` verifies those edges and lists a Safe whose modules or guard the file does not declare as `OUT OF SCOPE`, like an undeclared timelock: a module executes without the signers, so a threshold that checks out says little while one is left out. Before, a disclosure of a Safe with modules and a guard mentioned neither and checked clean.
- `disclosure check` settles a UUPS proxy's upgrade authority by simulation instead of reporting it `unverifiable`. A no-op upgrade to the current implementation is run as an `eth_call` at the pinned block from the declared controller and from a stranger; the `UPGRADE` power is `ok` only when it succeeds from the controller and reverts from the stranger, and stays `unverifiable` with the reason otherwise. The same applies to a Diamond with no `owner()`. `disclosure draft` tries the upgrade from the owner, admin, wards and role holders it finds and declares the ones it succeeds from. A disclosure with no `UPGRADE` power on a UUPS proxy reads as before.
- `disclosure draft` finds an upgrade gated through a role registry. A UUPS proxy that has no `owner()` and asks a separate `roleRegistry()` who may upgrade gave the draft no one to try, so the upgrade stayed undeclared and unverifiable. The probe now follows `roleRegistry()`, and the draft tries the registry and its owner as the upgrader; as always, a controller is declared only when the simulated upgrade succeeds from it and reverts from a stranger.
- `probe` and `disclosure` read the older Gnosis MultiSigWallet (`required()` of `getOwners()`) as a multisig with its threshold and owners. Before, it was a plain contract and its threshold was invisible: a 1-of-N wallet looked like any other owner. `probe --foundry` pins `required()` and the owner list.
- `probe` and `disclosure` read a proxy that keeps its logic contract in `target()` and swaps it through `setTarget(address)` as upgradeable. No ERC-1967 slot names the logic contract, so it read as a fixed, owned contract. Who holds the swap is not assumed: it is `owner()` only when a simulated swap succeeds from the owner and reverts from a stranger; otherwise the proxy is reported upgradeable with its authority unread. `probe --prove` proves it and `probe --foundry` pins `target()`.
- Role names are also read from the verified source: a role declared as a private or internal constant (`keccak256("PAUSE_ROLE")`) has no getter in the ABI and used to print as a hash. The lookup now follows ZeppelinOS implementation slots too, so roles behind an older proxy are named.
- `disclosure diff old.json new.json` lists what changed between two versions of a disclosure (records added, removed, changed; a narrower scope called out) and checks the nonce: two different files must not share one, and it never goes down. No chain is read; exit 1 when the rule is broken. `disclosure check --previous old.json` adds the same to a check, and `disclosure draft --previous old.json` writes the next version: the old file untouched when only the block moved, the next nonce when something changed.
- A read that comes back "block not found" for the block just pinned is asked again (three times over six seconds) before it fails. A keyless endpoint is often several backends behind one address: a check pins the head one of them reported, and the next read can land on a backend that has not seen it yet. Seen once in CI as `could not read chain state: block not found`, passing on rerun. A block that is truly gone still fails, a few seconds later.
- The quick-start commands in the README and the `probe_rpc_url` lines in `examples/` name keyless endpoints on which they complete; each was run as written. The Base chain in `examples/multichain.yaml` set a 500-block log range on an endpoint that accepts 100, so it could not poll as written; it now uses one that serves 1,000. When a read is refused for rate limiting (HTTP 429), the hint says so (wait, or pass another `--rpc`) instead of advising an RPC "that serves eth_call".
- A probe makes about a third of the requests it did, and on a rate-limited public RPC runs about three times faster. Each standard getter (`owner()`, `admin()`, `getThreshold()`, `getMinDelay()` and the rest) went out as a request of its own, about 41 requests per contract; a public endpoint refuses part of a burst like that, and every refused request is retried after a pause. The getters now go out together through Multicall3, one request per contract, and an answer from the batch is used exactly as a single call's would be. A batch shares one gas allowance, so its last call is a gas canary, the modexp precompile at a known price: when a contract burns the allowance, as contracts compiled before late 2017 do on a selector they do not know, the canary does not run, the batch is discarded and each getter is asked on its own as before. Measured on 52 live roots (103 contracts on Ethereum, Arbitrum, Optimism and Base), each probed both ways at one pinned block: identical output, 4,121 requests down to 1,495, 264 s down to 71 s. An endpoint that cannot run the canary (a low gas cap on `eth_call`) is not sent a fourth batch. Where Multicall3 is not deployed, nothing changes. `disclosure draft`, `disclosure check` and `collateral` read through the same probe.
- Every ward of a Maker-style contract is listed, not one. A `wards` mapping does not enumerate its members, and the probe tested a single candidate (Sky's pause proxy), so a contract with many wards printed one and a disclosure of it checked clean. With `--roles-from-logs` (the default for `disclosure draft` and `check`) the contract's `rely` / `deny` logs are now replayed, in either form they are logged, and each address they name is confirmed with `wards(address)` at the pinned block. `check` reports a ward the file does not declare as undisclosed. Not seen this way: a ward set in a constructor that logged nothing, was never denied and never called `rely` or `deny` itself. Without the replay, the report and the result's `scope` say that only one candidate was tested. A fallback that answers every call is no longer read as a `wards` mapping. Two things follow from seeing whole ward lists. Contracts that authorise each other (each a ward of the other, as Maker-style modules are) form a loop, and a loop is no longer read as a controller outside the timelock: what decides is who controls the loop from outside, and a loop nobody controls from outside is still reported. And the findings about wards are written once every ward list is in, so they do not depend on the order the contracts were replayed in.
- The monitor alerts when a Maker-style ward is added or removed. A ward can call every `auth` function on its contract, and until now the watcher said nothing when one changed: there was no `Rely` / `Deny` entry in the catalog. Both forms are decoded under the same two event names: the `Rely(address)` / `Deny(address)` events newer contracts emit, and the anonymous call notes older ones log (LibNote, and the Vat's own layout, which has no sender topic). Adding a ward is `critical`, removing one `high`.
- `probe --foundry` pins a governor's voting delay, voting period and proposal threshold, so a vote shortened or a proposal threshold lowered fails `forge test` by name. Before, the generated test said nothing about them, and its count of unpinned facts did not include them. The quorum is pinned where the contract states one value (`quorumVotes()`, or `quorumNumerator()` as a share of supply); where neither answers, a `// not pinned:` line says so.
- A governor is recognised and typed. A contract that answers `votingDelay()`, `votingPeriod()` and `proposalThreshold()` is a `GOVERNOR` node carrying those values and the clock they are counted in, in `probe` output and in a disclosure, and `check` holds them to the chain. Before, the governor behind a timelock drafted as a plain contract node, and any contract declared `GOVERNOR` passed. A declared `GOVERNOR` that does not answer like one is now `unverifiable`; a governor declared `CONTRACT` is still accepted.
- `disclosure init` pins the CI check to the ownerwatch version that drafted the file. The workflow it wrote installed 0.15.0, and an older checker does not know record kinds a newer draft uses: most come back unverifiable, but a Compound-style timelock's `admin()` declared as `OWNERSHIP` came back as a mismatch, so a first CI run could fail on a correct file. Raise `version` in the workflow when you re-draft with a newer ownerwatch.
- A role replay that cannot finish says so after a handful of requests. An endpoint that serves `eth_getLogs` only in short ranges (on Base, each keyless public one tried) used to spend its whole request budget and fail minutes later with a budget error; it now stops as soon as the range limit is known, with the limit, the number of requests it would take and the flags that avoid it. A range refused with a bare HTTP 400 or 413 is recognised as a range limit.
- Where the logs cannot be replayed and a keyless explorer answers for the chain, `probe --roles-from-logs` and `disclosure draft`/`check` list role grants from the explorer's index and confirm each with `hasRole` at the pinned block. The report's scope line and a draft's `scope.assumptions` say that holders came from an explorer, and that an index can miss a grant.
- `disclosure draft` declares the controllers a contract names through a getter of its own, and Maker-style wards. Before, a contract controlled through `admin()` with no `owner()`, or through `wards`, drafted with no powers at all, and a vault's `curator()` and `guardian()` were left out; each file checked clean. They are now `NAMED` powers (the power carries the getter and `check` calls it, so any zero-argument address getter can be declared; an Aragon app's `kernel()` and a Balancer-style `getAuthorizer()` are drafted too) and `WARD` powers, and one the file leaves out on a declared component is reported undisclosed.
- A component can assert `immutable: true`, and `disclosure check` tests it instead of inferring immutability from a missing upgrade power: `mismatch` on an implementation, admin or beacon slot, an `upgradeTo`/`upgradeToAndCall` entry point, a `setTarget` swap, a `deprecate(address)` redirect or a Diamond's `diamondCut` facet; `unverifiable` when the code delegates calls outside a recognised pattern; `ok` otherwise. It is about the code, not about owners. `disclosure draft --assert-immutable` writes the claim only where the check would confirm it.
- A two-step ownership transfer in flight is part of a disclosure: `draft` declares the pending owner as a `PENDING_OWNERSHIP` power, `check` verifies it against `pendingOwner()`, and a pending owner the file leaves out is reported undisclosed (exit 1). The successor can take the contract by accepting, with nothing more from the current owner.
- An OpenZeppelin AccessManager role power carries the holder's `executionDelay`: `draft` writes it and `check` compares it with the manager's `hasRole`. The same role can be instant for one holder and a week away for another, and a disclosure without the delay made them look alike.
- `disclosure draft` lists an EIP-2535 Diamond's facet addresses on the component (`facets`), and `check` holds the list to `facetAddresses()` when it is there.
- `disclosure draft --signers` lists each multisig's signer addresses on its node (`controllers`), and `disclosure check` holds the list to the chain when a node carries it. Threshold and owner count alone do not move when one signer is swapped for another.
- The watcher names an indexed `ProposalExecuted` by its contract. The log is identical for Lido's Emergency Protected Timelock and for a Governor that indexes the proposal id (Aave Governance V3), and every one was labelled `EmergencyProtectedTimelock`, "timelock proposal N executed". Lido's timelock keeps that; any other contract is read as a Governor: "proposal N executed".
- The watcher decodes Aave Governance V3's `ProposalCanceled`, which indexes the proposal id where OpenZeppelin's Governor leaves it in the data. Before, the cancellation was still raised, but as a raw "layout ownerwatch cannot decode" alert without the proposal number.
- `OWNERSHIP` of a Compound-style timelock is its `admin()`, in `draft`, `check` and the `OWNER_OF` edges. A disclosure that declares such a timelock as a component without that power now reports it undisclosed.
- `probe --prove` proves an owner on `nominateNewOwner(address)` (Synthetix's `Owned`), which has no `transferOwnership` to simulate.
- **Upgrade note for drift baselines.** The probe reads more than it did, so a committed `probe --markdown` report (the ownerwatch Action's baseline) or a `probe --foundry` test from an earlier version can differ once, with nothing changed on-chain: a role that printed as a hash now prints by name, an older multisig gains `kind legacy-multisig` with its threshold and signers, a `setTarget` proxy gains its implementation and upgrade admin, a contract with `roleRegistry()` gains that line, a governor gains its voting parameters, and a contract with wards can gain wards. A disclosure checked while an ownership transfer is pending now fails until it declares the pending owner, and so does one that leaves out an `admin()`, a named role such as `curator()` or `guardian()`, or a ward on a declared component: re-draft, or add the powers. Regenerate the baseline after upgrading. The Action pins the ownerwatch version it installs, so this happens only when you raise `version`.

## 0.16.0 - 2026-11-11

- `probe` and `disclosure draft`/`check` recognize EIP-2535 Diamonds. A Diamond's code is replaceable through `diamondCut`, an upgrade path no ERC-1967 implementation/admin/beacon slot reveals, so a Diamond previously read as a plain, non-upgradeable owned contract — a false "immutable", the one thing the tool must never report. The probe detects a Diamond from its loupe (`facetAddresses()` confirmed by the IDiamondLoupe ERC-165 id or a self-consistent `facetAddress()`), marks it upgradeable, and names the diamondCut gate as `owner()` (the reference implementation's restriction; a note flags that a non-standard diamond should be confirmed). A disclosure then carries the Diamond's `UPGRADE` power and `check` verifies it; a diamond with no readable `owner()` is reported upgradeable-but-unverifiable, never immutable.
- `probe --prove` proves the diamondCut gate of an EIP-2535 Diamond. An empty `diamondCut([], 0x0, "")` run as an `eth_call` succeeds from `owner()` (a no-op cut) and reverts from a stranger, so the gate is proven from chain state rather than assumed to be the owner by the reference-implementation convention — and a non-standard diamond whose diamondCut is gated by something other than the owner comes back not proven, flagging it. The diamondCut selector lives in a facet reached by delegatecall, so its presence is read from the loupe, not the diamond's own runtime code. `eth_call` only; nothing is sent.
- The default event catalog monitors an EIP-2535 Diamond's `DiamondCut`. A diamondCut replaces facet code — a code upgrade that no ERC-1967 implementation/admin/beacon slot reveals, so a monitored diamond's upgrades previously passed unseen unless a `custom_events` entry was added by hand. It is now built in (critical; the alert names how many facet changes the cut carried), completing Diamond coverage across probe, disclosure, `--prove` and monitoring.
- `probe --foundry` pins an EIP-2535 Diamond's facet set. The generated `AdminSurface.t.sol` asserts `facetAddresses()` returns the same facets, so on a fork `forge test` fails naming the change when a `diamondCut` adds, removes or replaces a facet — the only self-contained check that catches a facet-level code upgrade, which no ERC-1967 slot reveals. Completes Diamond coverage across probe, disclosure, `--prove`, monitoring and the drift test.
- `probe` reads a Gnosis Safe's transaction guard (Safe 1.3.0+). A guard's `checkTransaction`/`checkAfterExecution` run on every Safe transaction and can revert any of them — a policy or veto layer, and a compromised guard can block all Safe activity — so it is a control vector no owner or module read reveals. The report names it, the machine-readable facts carry a `guard` line (so the monitoring Action catches a guard change on re-probe), and `probe --foundry` pins the guard slot so a guard change fails `forge test`. (The facts and the drift test now also carry a Diamond's `facet` lines.)

## 0.15.1 - 2026-11-09

- `probe` names Injective's native EVM (chain id 1776) `injective`, so `probe --rpc <injective-rpc>` and suggested configs label the chain instead of `chain 1776`. Injective EVM is standard EVM; the probe already reads its proxies, Safes and roles.
- Docs: a [10-minute control-disclosure quickstart](docs/disclosure-quickstart.md) that chains `disclosure draft` → review → `disclosure check` → the CI Action with a status badge → the shields.io embed, taking a protocol from zero to a published, chain-checked ERC-8241 disclosure.

## 0.15.0 - 2026-11-09

- `ownerwatch collateral --json` prints the report as a stable, machine-readable JSON object (vault and pin metadata, loan asset, `totalAssets`, each collateral ranked by allocation with its `owner`/`upgrade`/`mint`/`pause` summary, findings, what it wraps, its markets and oracles, and the coverage gaps). Amounts are raw-integer strings so a JavaScript reader keeps full precision; shares are exact. For a risk dashboard or a feed, next to the existing `--markdown` and `--yaml`.
- `disclosure check --badge <path>` writes a [shields.io](https://shields.io/badges/endpoint-badge) endpoint-badge JSON ("control disclosure: verified", or "N issues" in red) in the same run, so a protocol's CI turns an ERC-8241 disclosure into a live, self-hosted README badge that reddens on control drift — one command, no mapper script and no backend.
- `probe --markdown` ends with a short, price-free pointer to the written control-audit and monitoring service. When the report found a critical control gap — an EOA on a control path, a zero-delay or absent timelock, a 1-of-N Safe, or a Safe module that can act without the signers — the pointer names that risk class. Suppress it with `OWNERWATCH_NO_FOOTER=1`; the terse and JSON output never carry it.
- Documentation: a migration-from-Defender guide and four admin-monitoring how-tos (Safe signers, proxy upgrades, role grants, timelock queue); a pre-audit control checklist; a repeatable admin-surface review template with a worked example (Compound III USDC, honest negative); a self-serve control-disclosure status-badge guide; and a second chain-verified ERC-8241 disclosure example (Compound III USDC).

## 0.14.0 - 2026-11-05

- `probe --prove` backs each finding with a simulation. It runs the privileged call as an `eth_call` at one block, once from the holder and once from a stranger (`0x…dEaD`), and reports `proven: <fn> succeeds from <holder>, reverts from a stranger` only when the holder's call succeeds and the stranger's reverts. Owners (`transferOwnership`/`setOwner`/`setPeer`), upgrade admins (`upgradeTo`/`upgradeToAndCall`), `DEFAULT_ADMIN_ROLE` holders (`grantRole`), mint and pause role holders, and OpenZeppelin timelock proposers (`schedule`) that are an EOA or a Safe are tested; the function and calldata come from the verified ABI with safe dummy arguments. A call that reverts from both (gated by state, not the caller), succeeds from both, or whose arguments cannot be guessed is reported `not simulated: <why>`, never proven. `eth_call` only; nothing is sent. The report gains a Proofs section (`markdown_report(..., prove=True)`); `--prove` cannot be combined with `--foundry`.

## 0.13.1 - 2026-11-05

- `ownerwatch collateral <vault>`: a curator collateral report for MetaMorpho V1 and Morpho Vault V2. Finds the vault's markets from chain state, ranks its collateral by allocation, and shows who can mint, upgrade or pause each token (and what it wraps) with any timelock delay, each market's oracle and its owner, and a config that watches all of it. Every read is at one pinned block; a failed read is reported, never clean. `make_w3` keeps the chain id after the first request: web3 asked for it before every `eth_call`.
- `probe` reports a Safe module that is a Zodiac Delay modifier with its cooldown and the modules that can queue through it, instead of only "can execute without the signers".

## 0.13.0 - 2026-11-05

- `probe` reads `getAdmin()` when a contract has no `admin()`: some UUPS proxies gate upgrades on it, and the path was invisible.
- `probe --foundry` prints `AdminSurface.t.sol`, a self-contained Foundry test pinning the admin surface the probe read at one block: owners, ERC-1967 slots, role holders, Safe signers, thresholds and modules, timelock delays, AccessManager roles. On a fork (`OWNERWATCH_RPC_URL`) `forge test` fails naming what changed; anything it cannot pin is listed as `// not pinned: <why>`.

## 0.12.1 - 2026-11-05

- `probe` tests a plain `ADMIN_ROLE` by name, so a probe without a log replay finds its holders.
- EOA findings state what the chain shows ("no timelock or multisig on-chain") and no longer say "one private key": the chain shows an address, not how its key is held, and an EOA may be an MPC wallet. Reports with an EOA finding say so in one line.

## 0.12.0 - 2026-11-03

- `custom_events` in the config: alert on a protocol's own admin events, by Solidity signature or, for an unverified contract, by topic0. A log that does not match its declared layout still alerts, raw.
- `backfill` reports a failed read in one line and exits 2, without a traceback or the RPC key.

## 0.11.1 - 2026-11-03

Documentation only; no code changes. The PyPI page now shows the quick start that works from an empty directory and the demo that prints alerts, and its links to the docs resolve.

## 0.11.0 - 2026-11-02

A full audit of the watcher, the probe and the disclosure checker. The theme: a quiet result must mean nothing happened, never that something failed.

### Watcher
- Safe 1.4.1 and 1.5.0 index `AddedOwner`, `RemovedOwner`, `EnabledModule`, `DisabledModule`, `ChangedGuard`, `ChangedFallbackHandler` and `ExecutionSuccess/Failure`. These logs matched the catalog and then failed to decode, so signer changes on current Safes produced no alert. They decode now. So does `Upgraded` with the implementation in the data, as USDC's proxy emits it.
- A log whose topic is in the catalog can no longer vanish: if it will not decode, it alerts raw, at its usual severity. Invalid UTF-8 in a proposal description no longer hides the proposal.
- Failed deliveries go to an outbox in the state file and are retried every poll, oldest first. 429 responses wait out `Retry-After`. A payload the sink rejects (400, 413, 422) is dropped with an error so it cannot block the rest.
- The heartbeat pings only after a fully healthy poll: scans, Safe checks and deliveries all worked. Chains sharing one URL ping only when all of them are healthy.
- `eth_getLogs` ranges shrink to what the RPC accepts and progress is saved per chunk, so a 10-block cap no longer wedges a backlog. A getLogs failure no longer skips Safe queues and native balances. `start_block: latest` is fixed on the first poll, so an outage straight after start loses nothing.
- A native-only treasury reads the head, not a frozen block. One failing Safe no longer silences the others. Safe state is per chain: state files from earlier versions are read and upgraded.
- Token `decimals` left out of a config are read from the token. They were assumed to be 18, which hid a 50M USDC transfer.
- Timelock calls with an empty signature are decoded from their calldata, and tuple signatures keep their arguments. Queued Safe transactions already seen cost no more RPC reads.
- `run --once` polls every chain and exits 1 if any failed; before, the first dead chain stopped the rest.
- Webhook, Telegram and RPC secrets no longer reach the logs. Clipped alerts keep their block and transaction. On-chain text is escaped for Slack. Cursor writes are atomic.

### Config and CLI
- **Stricter configs:** an unknown key, a bad `min_severity`, `start_block`, `max_block_range`, `confirmations` or `poll_interval_seconds`, half a Telegram setup, `min_native_drop: 0` and two chains sharing a state file are now errors. A misspelt `discord_webhok` used to mean a watcher that never alerted anyone.
- A Safe with no `chain:` uses the config's own chain, not Ethereum's service. Safe chain keys match the live service (`pol`; `matic` still works).
- `validate` exits 1 when the RPC fails or an address has no code, and also checks tokens, collections and Safes. `test-alert` ignores `min_severity` and exits 1 on a dead sink. `backfill` never posts to webhooks, as documented. `python -m ownerwatch` passes on the exit code.

### Probe
- **A failed read is not a clean report.** Only a revert means "no such function". Rate limits, pruned state and dead RPCs are retried and then exit 2; a failed role replay says so in the report and exits 2.
- Beacon proxies: the beacon's owner is the upgrade authority, and the beacon is in the report and the suggested config. A clone of a beacon proxy is upgradeable through that beacon.
- ZeppelinOS and EIP-1822 proxy slots are read, so USDC and other early proxies are proxies.
- Controllers are followed to the end of the chain, not two hops, and the result no longer depends on the order of the targets.
- A getter that returns a bool, a number, a string or a hash no longer invents a key at `0x...01`. Junk in a proxy slot is not a proxy. Catch-all fallbacks no longer crash the Safe check.
- Role replay covers every AccessControl contract found, not only the targets, and reports every powerful role, not only `DEFAULT_ADMIN_ROLE`. A zero-valued getter like `merkleRoot()` no longer renames `DEFAULT_ADMIN_ROLE`. An EOA proposer on a timelock is a finding.
- Safe modules are read and reported: a module executes without the signers.
- AccessManager: an implementation's ABI is used behind a verified proxy; contracts the manager owns count as targets; replay also reads guards from `TargetFunctionRoleUpdated`. New findings: a sensitive function or a role admin open to `PUBLIC_ROLE`, a short execution delay (any delay used to hide the holder), a pending grant. Claims are now true: no `calls deposit` from selectors nobody configured, grant and guard delays are stated, closed targets have no callers, a role only reaches the targets it guards.
- `delay()`, `getDelay()` and `minDelay()` make a timelock only with timelock functions behind them, so a parameter named `delay` no longer hides the owner's key. Wording fixed: 2-of-4 is half, not fewer than half; 1800s is 30m, not 0h; a timelock with an EOA admin is not "no timelock".
- `--config` now honours `--roles-from-logs`, `--role-candidates`, `--logs-rpc` and `--chain-name`, and names the chain from its id when `chain_name` was left at its default.
- Reports gain a **Full facts** block: every control fact with full addresses, one line each. The ownerwatch Action compares it. Owner and pending owner also appear in the table.
- A report states each AccessManager finding once, on the manager, not once per target.

### ERC-8241
- AccessManager roles are drafted, checked and counted for completeness (`accessManager:<id>`). Node kinds `aragon-app` and `access-manager` map to `CONTRACT`, so a real stETH draft checks clean.
- A UUPS proxy's authority is `unverifiable`, never `ok` or a false mismatch. A power with no bound controller is `unverifiable`, never `ok`.
- Drafts store `roleHash`, so a check does not depend on Sourcify being up; a name with neither a hash nor an ABI is `unverifiable` when it misses. Node ids use whole addresses, since vanity prefixes collided. The manifest hash is over the text as written, for non-ASCII names too.
- `check` exits 2 when the chain cannot be read, and blocks with long `extraData` no longer crash it.

### Hosted
- A customer's YAML cannot write outside its state directory, write files, or reach private networks and cloud metadata. A typo in a running customer's config keeps the old watcher running. Stop requests are honoured during catch-up.
- `Subscriptions.sol`: adding chains to an active subscription pays for them over the time left, and reducing them waits for expiry. Before, a one-period renewal changed the chain count for the whole remaining term.

## 0.10.1 - 2026-11-01
- probe: an EIP-7702 delegated account is classified as an EOA (one private key still controls it) and its delegate is shown; before, its 23-byte code made it look like a contract with "no recognised timelock".
- probe: operational keys that control assets or pricing without being an owner are read and classified: `fundsHolder()`, Lagoon `safe()` and `valuationManager()`, `curator()`, `guardian()`. An EOA or 1-of-N Safe in one of these seats is a finding.
- probe: the Ownable-timelock heuristic (`delay()` + `owner()`) now needs a delay of at least one hour, so a price-update parameter named `delay()` is no longer reported as a "0h timelock".

## 0.10.0 - 2026-11-01
- probe: OpenZeppelin AccessManager. A contract's `authority()` is followed to its AccessManager; the roles guarding the target's functions (from its verified ABI) and every role admin above them are mapped, and holders are found among probed addresses, `--role-candidates` and the signers of every Safe found, iterating as new holders appear, or with `--roles-from-logs` by replaying RoleGranted/RoleRevoked and confirming with hasRole. A single key or 1-of-N Safe holding ADMIN_ROLE, a role-admin role or a function role with no execution delay is a finding, written as what it unlocks ("can grant itself or others roles 200 (calls execute)").
- probe: EIP-1167 minimal-proxy clones are recognised and shown as non-upgradeable clones of their implementation.
- watch: AccessManager events (role grants and revokes with execution delay, role admin, function-role, target-closed and delay changes, scheduled operations) and AuthorityUpdated on managed contracts.

## 0.9.3 - 2026-11-01
- README: "Support the project" section removed with FUNDING.json and .github/FUNDING.yml (no donation address or Drips link).

## 0.9.2 - 2026-10-29
- probe: the report and config chain name is inferred from the RPC chain id when `--chain-name` is not given. Before, it defaulted to "ethereum", so an L2 report run without the flag was titled "on ethereum".
- probe: `--role-candidates` tests extra addresses (a protocol's Safes and keys from its docs or other chains) for AccessControl roles without probing them as targets; a role holder found by enumeration or by a candidate is classified before its finding is written.
- README: services without prices or a payment wallet (terms are shared before anything is paid); the hosted tier is described as operator-neutral software; dead Giveth link removed.
- probe: DEFAULT_ADMIN_ROLE, MINTER_ROLE and UPGRADER_ROLE held by a multisig that acts outside any timelock are now findings ("it takes effect immediately, while upgrades wait 48h"), as they already were for single keys. Before, a deployment whose upgrades were timelocked but whose roles sat on a bare Safe was summarised as having no zero-delay paths. Pause roles on a Safe stay out on purpose.

## 0.9.1 - 2026-10-29
- disclosure: completeness replays RoleGranted/RoleRevoked logs up to the pinned block by default (every role holder, confirmed with hasRole at that block); roles are compared by hash and named from the contract's own bytes32 getters. `--no-roles-from-logs`, `--logs-rpc`, `--from-block`.
- probe: governance shapes of large protocols, each checked on mainnet: Aragon apps (Lido stETH, Curve's DAO agent) recognised through `kernel()`/`appId()` and treated as DAO-governed; Balancer-style `getAuthorizer()` followed to the actual authorizer; AccessControlEnumerable role members listed directly (no candidates needed); Euler-style `upgradeAdmin()`; Curve-style `dao()` and `emergency()`; Maker/Sky `wards` with the Sky pause proxy, and DSPause (`delay()` + `authority()`) as a timelock (Spark resolves to the 48h pause).
- probe: after role holders are known, "no recognised timelock" findings are re-evaluated, counting an owner-less AccessControl contract's DEFAULT_ADMIN_ROLE holders as its controllers (Euler's FactoryGovernor behind its 4-day timelock).
- probe: fixed a crash when an enumerable role had no members.

## 0.9.0 - 2026-10-29
- `ownerwatch disclosure draft|check`: ERC-8241 (Protocol Control Disclosure) support. `draft` writes a disclosure from chain state (components, nodes, powers, and the controller chain as edges); `check` verifies one at a pinned block, record by record (ok, mismatch, unverifiable), and lists observed control over the declared components that no power declares. Exit code 1 on any mismatch or undisclosed power. See docs/erc-8241.md; Aave V3 examples in examples/erc-8241/.
- probe: Aave V3 is read correctly. Immutable-admin proxies (the Pool, answering `admin()` only to their admin) resolve to their admin, found by asking as each address embedded in the bytecode. The Governance V3 PayloadsController counts as a timelock, with the shortest delay in its executor settings. A contract counts as timelocked when every controller it has leads to a timelock within four hops, so the Executor and the PoolAddressesProvider no longer get a false "no recognised timelock" finding.
- Tests: Aave-pattern fixtures (immutable-admin proxy, provider, executor, PayloadsController); the full suite, including the anvil tests, passes locally.

## 0.8.0 - 2026-10-29
- Governance systems that ownerwatch could not read before, each checked against 90 days of mainnet logs (tests/fixtures/governance_logs.json):
  - Sky: DSPause spells as DSNote call logs (plot, exec, drop, setDelay, read from the calldata the note carries), LogSetOwner, LogSetAuthority, DSChief Lift.
  - Lido: Dual Governance and the Emergency Protected Timelock (proposals submitted, scheduled, executed; proposers, committees, delays, emergency mode, state changes).
  - Rocket Pool: DAO proposals added, executed, destroyed; contract upgrades pending and applied; RocketStorage guardian.
  - CoW Protocol solver allow-list, Gearbox ACL admins, 0x Settler deployer deployments and authorizations.
- A topic can now have more than one layout: the Emergency Protected Timelock's `ProposalExecuted(uint256 indexed)` shares its topic with Governor's unindexed one, and was silently dropped before.
- Alerts carry the block's own time (`block_time`); the JSONL `ts` uses it, so events are dated when they happened, not when a poll or backfill saw them.

## 0.7.6 - 2026-10-21
- probe: proxies whose upgrade admin is stored in their factory (Solady `ERC1967Factory` and forks, empty ERC-1967 admin slot) now resolve to the real admin via `adminOf(proxy)`, found from addresses embedded in the proxy bytecode plus Solady's canonical factory. Before, such proxies were reported as controlled by `owner()`, which overstated upgrade risk.
- probe: recognises Solady `Timelock` (`minDelay()`) and custom Ownable timelocks (`delay()` + `owner()`).
- probe: every finding names the link it concerns (upgrade admin, `owner()`, `admin()`); an `owner()` without a timelock is reported as owner-level settings, separate from the upgrade path.
- Examples and help text use the Tenderly public gateway for logs instead of rpc.flashbots.net, which was found to return incomplete logs silently

## 0.7.5 - 2026-10-21
- Aave Governance V3 PayloadsController: PayloadCreated (actions decoded like proposals), PayloadQueued, PayloadExecuted, PayloadCancelled, ExecutorSet, GuardianUpdated

## 0.7.4 - 2026-10-21
- `alerts.jsonl_path`: append every alert as a JSON line to a file, for feeds and archives
- README and example workflow point at the new `imal1ice/ownerwatch-action@v1` composite action

## 0.7.3
- `probe --config` honours `--rpc` (single-chain configs) and a new per-chain `probe_rpc_url`, and exits cleanly when the RPC rejects eth_call; examples carry `probe_rpc_url` so the drift check works out of the box
- probe: role replay no longer duplicates the "DEFAULT_ADMIN_ROLE held by EOA" finding

## 0.7.2
- `probe --roles-from-logs` works on free RPCs: the scan starts at the contract's creation block (Sourcify, else a code binary search), uses a public full-history log gateway per chain (Ethereum, Optimism, Arbitrum, Gnosis, Polygon; Base is range-limited) or `--logs-rpc`, splits ranges adaptively and remembers the working chunk size, and names roles from the verified ABI's bytes32 getters

## 0.7.1
- Decoded arguments format structs and bytes readably and clip long lists; calls on proxies decode via the implementation's verified ABI (Safe singletons included); Safe service timeouts are retried
- Fix: a Safe added to an existing config had its whole pending backlog alerted as new; seeding is now per Safe
- `daily_digest`: once-a-day summary of alerts by severity, so quiet and alive are distinguishable in the channel

## 0.7.0
- `probe --json`
- `examples/github-action-drift.yml`: weekly admin-surface drift check for a protocol's own repo
- `probe --config`: report on every contract and Safe in a config, per chain
- Discord alerts are colour-coded embeds with contract, chain, block and tx fields
- Safe execution events, including module executions that bypass the signer queue
- Governor ProposalCreated alerts list each action's target and decoded call

## 0.6.0
- `heartbeat_url`: dead-man's-switch ping after every successful poll
- Slack sink; Discord, Slack and Telegram messages clipped to their limits; one failing sink no longer blocks the others
- Subscriptions contract hardened after review: price slippage guard (`maxCost`), per-chain pricing enforced on-chain and by the runner, two-step ownership, zero-address checks, USDT-style tokens handled, fee-on-transfer rejected, effects before interactions, `PERIOD` naming
- Aave V3 (addresses provider, configurator), Morpho Blue, MetaMorpho and Lido core events
- `ownerwatch validate`, `docs/sample-alerts.md`, PyPI publish workflow (trusted publishing)

## 0.5.0
- `ownerwatch probe`: AccessControl role detection, `--roles-from-logs`, open-executor detection, `--markdown` report
- `ownerwatch hosted`: run a watcher per active on-chain subscriber
- `ownerwatch test-alert`
- Sourcify-verified calldata decoding, explorer links, backoff on 429s

## 0.4.0
- `probe` command, Governor and Aragon events, multi-chain process, docker-compose and systemd

## 0.3.0
- Safe queue watching, legacy Timelock events, verified example configs, Subscriptions contract

## 0.2.0
- NFT and native-balance outflows, timelock call decoding, CI

## 0.1.0
- Initial release
