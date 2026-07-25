# Security Audit — NFT-Marketplace (Galerie)

**Date:** 2026-07-25
**Commit audited:** `6b0b93a`
**Scope:** `contracts/`, `backend/`, `client/`, `migrations/`, `truffle-config.js`

> **Scope note.** This audit covers the code in *this repository only*. It is **not** an audit
> of `app.seasonpick.com` — that application's source is not present in this repo and the
> live site was not reachable from the audit environment. No findings below should be read
> as statements about SeasonPick.

---

## Verdict

**Not launch-ready for Base mainnet.** The contracts contain an unauthenticated privilege
setter that yields a direct token-theft primitive, the settlement path will permanently fail
for smart-contract wallets (the dominant wallet type on Base), and listings can never be
cancelled. The off-chain metadata service is unauthenticated and lets anyone overwrite the
metadata of any NFT.

There are also no tests for the marketplace contract — the contract that handles money has
zero coverage.

| Severity | Count |
|---|---|
| Critical | 3 |
| High | 6 |
| Medium | 8 |
| Low / Informational | 9 |

---

## Critical

### C-1 — `ArtToken.setMarketplace()` has no access control → theft of every minted NFT
`contracts/ArtToken.sol:45-48`

```solidity
function setMarketplace(address market) public {
    //require(msg.sender ==);
    marketplace = market;
}
```

The access-control check is commented out. Anyone may call `setMarketplace(attacker)` at any
time. Because `mint()` auto-approves `marketplace` for the freshly minted token
(`ArtToken.sol:29`), every token minted after the attacker's call is immediately transferable
by the attacker via `transferFrom`.

**Attack:** call `setMarketplace(attackerEOA)`; wait for any user to `mint()`; call
`transferFrom(victim, attacker, tokenId)`. Repeat. Cost: one transaction.

**Fix:** inherit `Ownable` (or a role) and gate the setter. Consider making it one-shot /
immutable after deployment, since there is no legitimate reason to repoint it.

```solidity
function setMarketplace(address market) external onlyOwner {
    require(marketplace == address(0), "already set");
    require(market != address(0), "zero address");
    marketplace = market;
}
```

### C-2 — `mint()` silently grants blanket transfer approval
`contracts/ArtToken.sol:25-38`

`mint()` calls `approve(marketplace, newItemId)` on the caller's behalf. Even with C-1 fixed,
this means holding a freshly minted token implies an outstanding approval the user never
consented to and is unlikely to know about. Any bug, upgrade, or key compromise on the
marketplace side converts directly into loss of every minted token.

**Fix:** remove the implicit `approve`. Require the seller to approve explicitly at listing
time (the standard marketplace flow), or use `setApprovalForAll` initiated by the user in the
UI so the grant is visible in the wallet prompt.

### C-3 — Unauthenticated metadata write: anyone can overwrite any NFT's metadata
`backend/routes/tokensRoutes.js:22-38`

`POST /tokens` has no authentication, no signature check, and no verification that the caller
owns `tokenId`. The `tokenId` key comes straight from `req.body`. Combined with `cors()`
configured with no options (`backend/server.js:7`, which emits
`Access-Control-Allow-Origin: *`), **any web page on the internet can silently overwrite the
name, description, and image of any token**, including tokens already sold.

Two further defects in the same handler:

- **Prototype pollution.** `tokens[tokenId] = {...}` with an attacker-controlled key: posting
  `tokenId=__proto__` writes through to `Object.prototype`.
- **Host-header injection.** The persisted `image` URL is built from
  `req.protocol + '://' + req.get('host')`. `Host` is attacker-controlled, so the stored image
  URL can be pointed at an attacker's domain permanently.

**Fix:** require a wallet signature (SIWE or a signed message) proving control of the token's
owner address, verify `ownerOf(tokenId)` on-chain before accepting a write, reject non-numeric
`tokenId`, use `Object.create(null)` or a `Map` for the store, and build absolute URLs from a
configured base URL rather than the `Host` header. Restrict CORS to your own origins.

---

## High

### H-1 — `.transfer()` bricks sales to smart-contract wallets
`contracts/ArtMarketplace.sol:81`

```solidity
itemsForSale[id].seller.transfer(msg.value);
```

`.transfer()` forwards a fixed 2300 gas stipend. Any seller using a smart-contract wallet
(Safe, Coinbase Smart Wallet, or any ERC-4337 account) whose `receive()` costs more than 2300
gas will cause `buyItem` to revert. On Base, smart wallets are the primary onboarding path, so
this is not an edge case — a large fraction of sellers will find their listings permanently
unbuyable. Because there is no cancel function (H-2), the token is then locked out of the
marketplace forever.

The 2300 stipend is also not future-proof against opcode repricing.

**Fix:** switch to a **pull-payment** pattern — credit `pendingWithdrawals[seller] += msg.value`
in `buyItem` and let the seller `withdraw()`. This also removes the reentrancy surface. If you
prefer a push, use `(bool ok, ) = seller.call{value: amount}(""); require(ok);` **with** a
`nonReentrant` guard.

### H-2 — No way to cancel or update a listing; tokens become permanently unlistable
`contracts/ArtMarketplace.sol` (whole contract; acknowledged in the file's own TODO)

`putItemForSale` sets `activeItems[tokenId] = true` and nothing ever sets it back to `false`
except a completed sale. There is no `cancelListing`, no price update, and no expiry. Consequences:

- A mis-priced listing can never be withdrawn.
- If the sale can never complete (H-1, or the seller revokes approval, or the seller transfers
  the token away), `activeItems[tokenId]` stays `true` forever and the token can **never be
  listed again**, by anyone, including future owners.
- A seller can grief the marketplace by listing and then revoking approval.

**Fix:** add `cancelListing(uint256 id)` restricted to the seller, which clears
`activeItems[tokenId]`. Add an optional `expiresAt` to each listing. Consider keying active
state on the current owner so a transfer invalidates a stale listing.

### H-3 — Stale listings: no re-validation of ownership or approval at purchase time
`contracts/ArtMarketplace.sol:69-84`

`buyItem` checks approval via the `HasTransferApproval` modifier but never re-checks that
`itemsForSale[id].seller` still owns the token. The `safeTransferFrom` will revert if they
don't, so funds are not lost — but the failure is late, wastes the buyer's gas, and combines
with H-2 to lock the token permanently.

More importantly, **listings never expire**. A listing created when ETH was at one price is
still live and buyable at any future price. With no cancel (H-2), sellers have no defence
against this; it is a systematic value-extraction vector against them.

**Fix:** validate `token.ownerOf(tokenId) == seller` inside `buyItem`, add listing expiry, and
allow cancellation.

### H-4 — Reentrancy surface in `buyItem` via `safeTransferFrom`
`contracts/ArtMarketplace.sol:69-84`

State is updated before the external calls, so the classic same-item double-spend is blocked.
However `safeTransferFrom` invokes `onERC721Received` on the buyer, handing control to
attacker code mid-execution, before the seller has been paid. There is no `ReentrancyGuard`.
The current code appears to survive this, but the margin is thin and any future change to the
function (fees, royalties, batch buys, ERC-20 payment) is very likely to introduce an
exploitable path.

**Fix:** add OpenZeppelin `ReentrancyGuard` and mark `buyItem` `nonReentrant`. Adopting the
pull-payment pattern from H-1 removes most of this surface.

### H-5 — Arbitrary file upload → stored XSS on the metadata origin
`backend/config/uploadConfig.js`

There is no MIME-type allowlist, no extension allowlist, and no size limit on `multer`.
Uploaded files are then served from the same origin by `express.static('imgs')`
(`backend/server.js:9`). An attacker can upload an `.html` or `.svg` file containing script
and get it served from your domain — stored XSS against every user of the metadata host.

The extension logic is also wrong:

```js
const fileExtension = file.originalname.split('.')[1];
```

This takes the *second* dot-separated segment, so `payload.svg.png` yields extension `svg`,
and a filename with no dot yields `undefined`.

**Fix:** allowlist image MIME types, validate with magic bytes (not the filename), take the
extension with `path.extname()`, set `limits: { fileSize }`, serve uploads from a separate
origin or a CDN bucket, and send `Content-Disposition: attachment` plus a restrictive CSP.

### H-6 — Marketplace contract has zero test coverage
`test/` contains only `ArtToken.test.js` (77 lines)

`ArtMarketplace.sol` — the contract that custodies and forwards user funds — has no tests at
all. For a mainnet launch this is disqualifying on its own.

**Fix:** full unit coverage of `putItemForSale` / `buyItem` including the failure paths, plus
fork tests against Base and an invariant/fuzz suite (Foundry) around the payment accounting.

---

## Medium

### M-1 — Overpayment is silently pocketed by the seller
`contracts/ArtMarketplace.sol:75, 81`

`require(msg.value >= price)` accepts overpayment, then `transfer(msg.value)` forwards the
entire amount. A buyer who overpays — by fat-finger or by a UI rounding bug — loses the excess
to the seller with no refund. The emitted `itemSold` event reports `price`, not `msg.value`,
so the overpayment is invisible to any off-chain indexer.

**Fix:** either `require(msg.value == price)`, or refund `msg.value - price` to the buyer.

### M-2 — Listings can be created at price 0
`contracts/ArtMarketplace.sol:47-67`

No minimum price. A zero-price listing is instantly sniped, and with no cancel function (H-2)
it cannot be withdrawn.

**Fix:** `require(price > 0)`.

### M-3 — No emergency stop, no admin, no upgrade path
`contracts/ArtMarketplace.sol`

The marketplace has no owner, no `Pausable`, and no way to halt trading if a vulnerability is
found post-deployment. For a mainnet launch you need the ability to stop the bleeding.

**Fix:** add `Pausable` with a multisig-held pauser role. Decide deliberately whether the
contract is immutable or upgradeable, and document it.

### M-4 — No marketplace fee, no creator royalties
`contracts/ArtMarketplace.sol:80-81`

100% of proceeds go to the seller. `ArtToken.Items.creator` is recorded but never used. If the
business model assumes a fee or royalty, it is simply absent; retrofitting it after launch
means a migration.

**Fix:** if fees are intended, implement them now with a `feeBps` cap and ERC-2981 royalty
support.

### M-5 — Unrestricted, unlimited, free minting with arbitrary metadata URIs
`contracts/ArtToken.sol:25-38`

`mint()` is public, unpaid, and uncapped, and the caller supplies an arbitrary `uri`. Anyone
can mint unlimited tokens and point their metadata at any content — including a byte-identical
copy of a high-value listing, for impersonation and scam listings.

**Fix:** gate minting (allowlist, payment, or role), rate-limit, and add off-chain duplicate
detection on the indexing side.

### M-6 — Frontend never verifies the connected chain
`client/src/pages/Home/index.js:52-61`

The app reads `web3.eth.net.getId()` and indexes into the Truffle artifact's `networks` map,
but never asserts the user is on Base. On the wrong chain the lookup yields `undefined` and
the app fails opaquely; worse, users can be prompted to sign transactions against a chain you
did not intend.

**Fix:** hard-code the expected chain ID, check it before every write, and prompt
`wallet_switchEthereumChain` when it does not match.

### M-7 — Production API base URL is always `http://localhost:3333/`
`client/src/services/api.js:4`

```js
baseURL: process.env.API_URL || 'http://localhost:3333/'
```

The client is built with `react-scripts` 4.0.3, which only inlines environment variables
prefixed `REACT_APP_`. `process.env.API_URL` is therefore **always `undefined`** in the
production bundle, and every deployed build will point at `localhost`. This is a
launch-blocking functional bug as well as a sign the config path was never exercised in
production.

Note also that the fallback is plain `http://` — any real deployment must be HTTPS.

**Fix:** rename to `REACT_APP_API_URL` and fail the build if it is unset in production.

### M-8 — Metadata store is a single mutable JSON file on one HTTP host
`backend/routes/tokensRoutes.js:10-13, 34`

Metadata lives in `db.json`, read once into memory at startup and rewritten with
`fs.writeFileSync` on every request. This means: lost updates under concurrency, no
durability, no backups, unbounded growth, and a trivial DoS. Because NFT `tokenURI` values
point at this host, **the host going away or being tampered with destroys or rewrites the
meaning of every NFT you have sold**.

**Fix:** for a mainnet NFT launch, pin metadata and images to IPFS or Arweave and store the
content hash in `tokenURI`. If a mutable API is genuinely required, back it with a real
database and treat it as authoritative-with-signatures, not as the source of truth.

---

## Low / Informational

- **L-1 — Floating pragma and floating dependency ranges.** `pragma solidity ^0.8.0`
  (`ArtToken.sol:2`, `ArtMarketplace.sol:2`), `solc: "^0.8.7"` in `truffle-config.js`, and
  `@openzeppelin/contracts: "^4.2.0"` in `package.json`. Deployed bytecode is not reproducible
  and a dependency bump can silently change semantics. Pin exact versions before deployment.
  (Note: this code will **not compile against OpenZeppelin v5** — `_exists()` was removed and
  `Counters` was dropped.)
- **L-2 — No Base network in `truffle-config.js`.** No Base mainnet or Sepolia entry, no
  `HDWalletProvider` wiring, no `evmVersion` pinned, and no contract-verification step. Set
  `evmVersion` explicitly rather than relying on the compiler default.
- **L-3 — Build artifacts committed into the frontend source tree.**
  `contracts_build_directory: './client/src/contracts'` commits full ABIs, bytecode, and
  deployment records (currently only Ganache networks `1337`/`5777`) into `client/src/`. Keep
  build output out of version control and ship only the ABI.
- **L-4 — `assert` used for an invariant that cannot fail.**
  `ArtMarketplace.sol:64` — `assert(itemsForSale[newItemId].id == newItemId)` is trivially true
  after the preceding `push`. In Solidity 0.8 a failing `assert` raises `Panic` and burns all
  remaining gas. Remove it.
- **L-5 — Redundant modifier check.** `ItemExists` (`ArtMarketplace.sol:37-40`) checks
  `itemsForSale[id].id == id`, which is always true given how items are appended.
- **L-6 — Missing revert reason.** `ArtMarketplace.sol:76` — `require(msg.sender != itemsForSale[id].seller)`
  has no message. Use a custom error.
- **L-7 — Events are not indexed and omit the seller.** `itemAddedForSale` /
  `itemSold` (`ArtMarketplace.sol:20-21`) declare no `indexed` parameters and never emit the
  seller address, making off-chain filtering by user impossible without replaying all logs.
  Index `id`, `tokenId`, and the participant addresses.
- **L-8 — Unused imports.** `ArtToken.sol` imports `ERC721URIStorage` and `ERC721.sol` but
  inherits only `ERC721Enumerable`; the `tokenURI` override reads from the custom `Items`
  mapping while borrowing `ERC721URIStorage`'s revert string. Confusing and adds compile
  surface.
- **L-9 — Backend hardening absent.** No `helmet`, no rate limiting, no request-size limits
  beyond Express defaults, no structured logging, and the port is hard-coded to 3333
  (`backend/server.js:12`). `express.static('imgs')` uses a relative path and so depends on the
  process working directory.

---

## Recommended path to mainnet

1. **Fix C-1, C-2, C-3 first.** These are exploitable as written.
2. **Rewrite `buyItem` around pull payments** (H-1, H-4, M-1) and add `cancelListing` +
   listing expiry (H-2, H-3).
3. **Add `Pausable` behind a multisig** (M-3), and use a multisig for deployment and any
   privileged role.
4. **Move metadata to IPFS/Arweave** (M-8, C-3). This is an architectural change; do it before
   you sell anything, not after.
5. **Write the test suite** (H-6): unit tests for every revert path, Foundry fuzz/invariant
   tests on payment accounting, and a fork test against Base.
6. **Pin every version** (L-1, L-2) and verify contracts on Basescan.
7. **Re-audit after remediation**, then run a testnet deployment with real users before
   mainnet.

### Not covered by this audit

Front-running and MEV analysis under Base's sequencer, gas/DoS profiling under mainnet
conditions, the full React application (only the web3 integration points were reviewed),
dependency CVE scanning (several dependencies here are from 2021 and are very likely to carry
known advisories — run `npm audit` and Dependabot), key management and deployment procedure,
and any off-chain infrastructure not present in this repository.
