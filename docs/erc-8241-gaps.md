# ERC-8241 from the verifier's side: what the records carry, and what they do not

[ERC-8241](https://ethereum-magicians.org/t/erc-8241-protocol-control-disclosure/28343) standardises what a protocol declares about who controls it. `ownerwatch disclosure` is the other half: it reads the chain, draws the control graph it observes, and checks a declared one against it. This page maps what the tool observes onto the draft's records (`Component`, `GraphNode`, `PowerDescriptor`, `GraphEdge`, `DisclosureScope`, `Freshness`), and lists where an observed control fact has no place to go, or has one only by a convention the tool had to pick.

It is written against the draft text in [ethereum/ERCs#1706](https://github.com/ethereum/ERCs/pull/1706) as it stood on 2 December 2026. The draft is explicit that it standardises disclosure and not verification; nothing here asks it to do otherwise. Each row is something a verifier ran into, with the code that handles it and a test behind it.

## What fits as written

| Observed on-chain | Record | Notes |
|---|---|---|
| A contract, its implementation, its upgrade admin | `Component` (address, upgradeability, implementation, admin node) | ERC-1967 and ZeppelinOS slots, beacons, factory-stored and immutable admins all land here. |
| `owner()`, an AccessControl role holder, a controller named by a getter (`admin()`, `curator()`, `guardian()`), a Maker-style ward | `PowerDescriptor` (kind, target, controller node) | Roles travel as name plus hash, so a check does not depend on a verified ABI later. A `NAMED` power carries the getter, and the check calls it, so a role specific to one protocol is still checkable. `PowerKind` is open in the draft; `NAMED` and `WARD` are names of ownerwatch's choosing. Wards, like role holders, are not listed by the contract: both are replayed from its logs and confirmed with a call. |
| A governor: voting delay, voting period, proposal threshold | A `GraphNode` of a declared type | The draft names node types and leaves their parameters open. ownerwatch writes `votingDelay`, `votingPeriod`, `votingClock` and `proposalThreshold` on a `GOVERNOR` node and checks them. Quorum is not written: it is a function of a block on most governors. |
| A Safe's threshold and owner count, a timelock's delay | `PowerDescriptor` raw execution parameters | The draft names threshold, controller count and delay. ownerwatch's JSON also writes them on the node, which is its own rendering. |
| Who owns or upgrades a controller, several hops up | `GraphEdge` (source, destination, directness) | |
| One deployment per chain | `ProtocolMetadata` chain ID | One record set per chain; the same address can differ between chains. See [one file per chain](erc-8241.md#one-file-per-chain). |
| A version counter | `Freshness` nonce | `disclosure diff` holds it to what changed. See [versions](erc-8241.md#versions-what-changed-and-the-nonce). |

## Where a control fact has no settled place

| # | Observed on-chain | What the draft offers | What ownerwatch does today | The open question |
|---|---|---|---|---|
| 1 | A timelock's own roles: who can schedule, execute and cancel | A node with a type; a `delay` parameter on the powers it controls | Declares the timelock as a `Component` with its role holders as powers; lists it as out of scope when a file does not | Is a controller reached from a covered component inside the scope by default? A disclosure can match the chain on every record while one address holds every role on the timelock. |
| 2 | A Safe module (executes without the signers) and a transaction guard (can revert what they sign) | "bypass flags" named among raw execution parameters but not defined in the text; `EdgeKind` left open | `MODULE_OF` and `GUARD_OF` edges, names of its own choosing; lists a Safe with undeclared ones as out of scope | A named edge kind, or a defined bypass flag, for "acts as this node without its controllers". |
| 3 | Who the signers are | Threshold and controller count | Optional `controllers` list on a multisig node (`draft --signers`), checked when present | A signer swap that keeps the count changes no declared number. Should the member set be declarable? |
| 4 | A role granted to the zero address, open to every caller (an open executor) | A node with an optional address binding | A node `anyone` bound to the zero address | A canonical way to say "any caller", so it is not read as an account. |
| 5 | Upgrade authority that lives in code (UUPS, a Diamond's `diamondCut`) | `Component` admin node, as a declaration | Settles a declared controller by simulating the upgrade from it and from a stranger; `unverifiable` otherwise | Nothing for the draft to change. For consumers: this record cannot be read from state, only tested. |
| 6 | Per-holder execution delay, grant delay and role admin on an OpenZeppelin AccessManager | One `delay` per power | Declares the role and its holders, and each holder's `executionDelay` on the power, checked against the manager's `hasRole`; grant delays and role admins are read by `probe` and not written into the disclosure | Delays that belong to a (role, holder) pair, not to a controller node; and delays on granting, which belong to a role. |
| 7 | A two-step ownership transfer in flight (`pendingOwner`) | Not modelled; `PowerKind` is left open | A `PENDING_OWNERSHIP` power, a kind of its own choosing, checked against `pendingOwner()`; a pending owner the file leaves out is reported undisclosed | A pending controller can take the contract by accepting. Is that a power kind the draft should name? |
| 8 | A Diamond's facet set | One implementation address per component | `upgradeable: true` with no implementation, and an optional `facets` list on the component, held to `facetAddresses()` when present | A component whose code is a set of addresses. |
| 9 | What the nonce and the manifest hash commit to | A monotonic nonce; a manifest hash | The hash covers the whole file, scope included; `diff` treats any changed file as needing a higher nonce | Whether scope, and the block a file was observed at, sit inside the commitment. Narrowing scope changes what "complete" means without changing a control path. |

One more, which is a missing statement and not a missing fact: **immutability**. A component that cannot be upgraded can say so only by leaving the upgrade power out, which reads the same as forgetting it. ownerwatch accepts `immutable: true` on a component and tests it ([a positive immutability claim](erc-8241.md#a-positive-immutability-claim)); the draft has no field for it.

Rows 1 to 3 share one shape: a number in the file is true and says less than it appears to. A delay without who can cancel, a threshold without what can bypass it, a count without who is counted.

## How this list was produced

Rows 1 and 3 came from an independent test of the checker on a live contract, posted in the ERC discussion; the rest from running `disclosure draft` and `check` on deployed systems and reading what the output left out. Each row that ownerwatch handles has a test in `tests/test_disclosure_scope.py` or `tests/test_disclosure_diff.py`. In row 6, grant delays and role admins are not in the tool's disclosure either; they are listed so that nobody reads their absence from a file as absence on-chain.

Corrections are welcome as issues.
