# Bastion-IP

**Version:** 1.0.0
**Network:** Stacks (Clarity)

Bastion-IP is an on-chain intellectual property registry for cybersecurity methods. It stores threat detection algorithms, penetration techniques, and defense architectures as tamper-evident records with tiered clearance enforcement, license management, and incident reporting. Access to sensitive records is governed entirely on-chain through a five-tier clearance system, with an immutable audit trail recording every privileged action.

---

## Table of Contents

- [Features](#features)
- [Access Tiers](#access-tiers)
- [Record Categories](#record-categories)
- [Record Statuses](#record-statuses)
- [Error Codes](#error-codes)
- [Contract Functions](#contract-functions)
  - [Admin Management](#admin-management)
  - [Clearance Management](#clearance-management)
  - [IP Record Management](#ip-record-management)
  - [Classified Payload Management](#classified-payload-management)
  - [License Management](#license-management)
  - [Incident Reporting](#incident-reporting)
  - [Access Gate Helpers](#access-gate-helpers)
  - [Audit Log](#audit-log)
  - [Statistics](#statistics)
- [Data Structures](#data-structures)
- [Installation](#installation)
- [Deployment](#deployment)
- [Usage Examples](#usage-examples)
- [Security Considerations](#security-considerations)

---

## Features

- **Tiered clearance system** — Six access levels from PUBLIC through CLASSIFIED, enforced per record at read time.
- **IP record registry** — Stores cybersecurity method metadata and a SHA-256 hash reference to off-chain payloads.
- **Classified payload index** — Encrypted payload references visible only to CLASSIFIED-tier principals.
- **License management** — Issue, verify, and revoke time-bounded or perpetual licenses for individual records.
- **Incident reporting** — OPERATOR-tier and above can file and resolve incident reports linked to IP records.
- **Revocation list** — Principals can be revoked instantly, stripping all access regardless of their recorded tier.
- **Immutable audit log** — Every privileged action appends a sequenced entry keyed to the block height and acting principal.
- **Redacted read responses** — Callers with insufficient clearance receive a sanitized stub rather than an error, preventing enumeration of sensitive content.
- **Bootstrap initialization** — The deploying principal is automatically granted CLASSIFIED clearance at contract initialization.

---

## Access Tiers

| Value | Name       | Description                                                         |
|-------|------------|---------------------------------------------------------------------|
| 0     | PUBLIC     | Read-only access to non-sensitive record metadata                   |
| 1     | ANALYST    | Read access to threat signatures and detection methods; audit log   |
| 2     | OPERATOR   | Read/write for active threat feeds and incident reports             |
| 3     | RESEARCHER | Access to penetration technique records                             |
| 4     | ARCHITECT  | Access to defense architecture blueprints                           |
| 5     | CLASSIFIED | Full access including top-secret algorithm payloads                 |

Only the contract owner may grant CLASSIFIED (tier 5) clearance. Admins may grant tiers 0 through 4. Revoked principals are treated as tier 0 regardless of their stored tier.

---

## Record Categories

| Value | Name               |
|-------|--------------------|
| 1     | Threat Detection   |
| 2     | Pentest Technique  |
| 3     | Defense Architecture |
| 4     | Incident Report    |
| 5     | Algorithm          |

---

## Record Statuses

| Value | Name     | Description                                    |
|-------|----------|------------------------------------------------|
| 1     | ACTIVE   | Live and accessible to qualified principals    |
| 2     | RETIRED  | Superseded; read-only, no hash updates allowed |
| 3     | DRAFT    | Created but not yet activated                  |
| 4     | REDACTED | Suppressed; blocked from `can-access-record`   |

---

## Error Codes

| Code | Constant                   | Meaning                                                  |
|------|----------------------------|----------------------------------------------------------|
| u100 | ERR-NOT-AUTHORIZED         | Caller does not have the required role                   |
| u101 | ERR-NOT-FOUND              | Requested record, license, or incident does not exist    |
| u102 | ERR-ALREADY-EXISTS         | Resource already exists                                  |
| u103 | ERR-INVALID-TIER           | Tier value is outside 0-5                                |
| u104 | ERR-INVALID-CATEGORY       | Category value is outside 1-5                            |
| u105 | ERR-INVALID-STATUS         | Status transition is not permitted                       |
| u106 | ERR-INVALID-INPUT          | A required string is empty or a value fails validation   |
| u107 | ERR-RECORD-RETIRED         | Operation not allowed on a retired record                |
| u108 | ERR-INSUFFICIENT-CLEARANCE | Caller's tier is below the required minimum              |
| u109 | ERR-OWNER-ONLY             | Operation is restricted to the contract owner            |
| u110 | ERR-REVOCATION-EXISTS      | Principal is already on the revocation list              |
| u111 | ERR-SELF-GRANT             | A principal may not grant clearance to themselves        |
| u112 | ERR-LICENSE-NOT-FOUND      | License ID does not exist                                |
| u113 | ERR-LICENSE-EXPIRED        | License block-height expiry has passed                   |
| u114 | ERR-LICENSE-REVOKED        | License has been administratively revoked                |

---

## Contract Functions

### Admin Management

#### `add-admin`
```
(add-admin (new-admin principal)) -> (response bool uint)
```
Grants admin rights to a principal. Only the contract owner may call this function. The contract owner principal itself cannot be added as an admin.

**Parameters**
- `new-admin` — The principal to promote to admin.

**Authorization:** Contract owner only.

---

#### `remove-admin`
```
(remove-admin (target principal)) -> (response bool uint)
```
Revokes admin rights from a principal.

**Parameters**
- `target` — The principal whose admin status is removed.

**Authorization:** Contract owner only.

---

#### `check-admin` (read-only)
```
(check-admin (who principal)) -> bool
```
Returns `true` if the given principal has admin rights, `false` otherwise.

---

### Clearance Management

#### `grant-clearance`
```
(grant-clearance (principal-to-clear principal) (tier uint) (notes (string-ascii 128))) -> (response bool uint)
```
Assigns a clearance tier to a principal. Admins may grant tiers 0-4. Only the contract owner may grant tier 5 (CLASSIFIED). A principal cannot grant clearance to themselves.

**Parameters**
- `principal-to-clear` — The principal receiving clearance.
- `tier` — Clearance level to assign (0-5).
- `notes` — Free-text annotation (max 128 characters), stored on-chain for audit purposes.

**Authorization:** Contract owner or admin. Revoked principals cannot receive new clearance.

---

#### `revoke-clearance`
```
(revoke-clearance (target principal) (reason (string-ascii 128))) -> (response bool uint)
```
Adds a principal to the revocation list, immediately reducing their effective tier to 0. The contract owner cannot be revoked.

**Parameters**
- `target` — The principal to revoke.
- `reason` — Explanation stored on-chain (max 128 characters).

**Authorization:** Contract owner or admin.

---

#### `reinstate-clearance`
```
(reinstate-clearance (target principal)) -> (response bool uint)
```
Removes a principal from the revocation list, restoring their previously recorded clearance tier.

**Parameters**
- `target` — The principal to reinstate.

**Authorization:** Contract owner only.

---

#### `get-clearance` (read-only)
```
(get-clearance (who principal)) -> (response {tier, granted-by, granted-at, notes} uint)
```
Returns the clearance record for a principal. If the principal is revoked, returns a stub with tier 0 and notes set to `"REVOKED"`. If no clearance has been granted, returns tier 0 with notes `"none"`.

---

#### `get-effective-tier` (read-only)
```
(get-effective-tier (who principal)) -> (response uint uint)
```
Returns the active clearance tier for a principal, accounting for revocation.

---

#### `check-revocation` (read-only)
```
(check-revocation (who principal)) -> (response (optional {revoked-by, revoked-at, reason}) uint)
```
Returns the revocation record for a principal if one exists, otherwise returns `none`.

---

### IP Record Management

#### `create-record`
```
(create-record
  (title       (string-ascii 128))
  (category    uint)
  (min-tier    uint)
  (hash-ref    (string-ascii 64))
  (description (string-ascii 256))
  (tags        (string-ascii 128))) -> (response uint uint)
```
Creates a new IP record in DRAFT status. Returns the assigned record ID. The `hash-ref` field should contain the SHA-256 hex digest of the off-chain payload, providing a tamper-evident link between the on-chain record and its external content.

**Parameters**
- `title` — Descriptive name for the cybersecurity method (non-empty).
- `category` — One of the defined category constants (1-5).
- `min-tier` — Minimum clearance tier required to read the full record (0-5).
- `hash-ref` — SHA-256 hex digest of the associated off-chain payload (non-empty, max 64 characters).
- `description` — Human-readable description (max 256 characters).
- `tags` — Comma-separated tags for classification (max 128 characters).

**Authorization:** Contract owner or admin.

---

#### `activate-record`
```
(activate-record (record-id uint)) -> (response bool uint)
```
Transitions a record from DRAFT to ACTIVE status. Only DRAFT records can be activated.

**Parameters**
- `record-id` — The ID of the record to activate.

**Authorization:** Contract owner or admin.

---

#### `retire-record`
```
(retire-record (record-id uint)) -> (response bool uint)
```
Marks a record as RETIRED. Retired records cannot have their hash updated.

**Parameters**
- `record-id` — The ID of the record to retire.

**Authorization:** Contract owner or admin.

---

#### `redact-record`
```
(redact-record (record-id uint)) -> (response bool uint)
```
Marks a record as REDACTED. Redacted records are blocked by `can-access-record`. This is an irreversible suppression action.

**Parameters**
- `record-id` — The ID of the record to redact.

**Authorization:** Contract owner only.

---

#### `update-record-hash`
```
(update-record-hash (record-id uint) (new-hash (string-ascii 64))) -> (response bool uint)
```
Replaces the SHA-256 hash reference on an existing record and increments its version counter. Not permitted on RETIRED records.

**Parameters**
- `record-id` — The ID of the record to update.
- `new-hash` — The new SHA-256 hex digest (non-empty, max 64 characters).

**Authorization:** Contract owner or admin.

---

#### `update-record-tier`
```
(update-record-tier (record-id uint) (new-min-tier uint)) -> (response bool uint)
```
Changes the minimum clearance tier required to read a record's full contents.

**Parameters**
- `record-id` — The ID of the record to update.
- `new-min-tier` — The new minimum tier (0-5).

**Authorization:** Contract owner or admin.

---

#### `get-record` (read-only)
```
(get-record (record-id uint)) -> (response (optional record) uint)
```
Returns the full record if the calling principal's effective tier meets the record's `min-tier`. If clearance is insufficient, returns a redacted stub with sensitive fields replaced by `"-- CLASSIFIED --"` and a note indicating insufficient clearance. Returns `none` if the record does not exist.

---

#### `get-record-metadata` (read-only)
```
(get-record-metadata (record-id uint)) -> (response (optional metadata) uint)
```
Returns the non-sensitive metadata fields (`category`, `status`, `min-tier`, `created-at`, `updated-at`, `version`) for any record, regardless of the caller's clearance tier. Returns `none` if the record does not exist.

---

### Classified Payload Management

#### `store-classified-payload`
```
(store-classified-payload
  (record-id     uint)
  (payload-ref   (string-ascii 128))
  (encryption-id (string-ascii 64))) -> (response bool uint)
```
Associates an encrypted off-chain payload reference with an existing IP record. Intended for the highest-sensitivity content accessible only to CLASSIFIED-tier principals.

**Parameters**
- `record-id` — The ID of the associated IP record (must exist).
- `payload-ref` — URI or reference identifier for the encrypted off-chain payload (non-empty, max 128 characters).
- `encryption-id` — Identifier for the encryption key or scheme used (non-empty, max 64 characters).

**Authorization:** Contract owner only.

---

#### `get-classified-payload` (read-only)
```
(get-classified-payload (record-id uint)) -> (response (optional payload) uint)
```
Returns the classified payload entry for a given record ID. Returns `none` if no payload has been stored.

**Authorization:** CLASSIFIED (tier 5) clearance required.

---

### License Management

#### `issue-license`
```
(issue-license
  (record-id  uint)
  (licensee   principal)
  (expires-at uint)
  (scope      (string-ascii 128))) -> (response uint uint)
```
Issues a license granting a principal the right to use a specific IP record. Returns the assigned license ID. The target record must be ACTIVE and the licensee must not be revoked.

**Parameters**
- `record-id` — The ID of the IP record being licensed.
- `licensee` — The principal receiving the license.
- `expires-at` — Block height at which the license expires. Pass `u0` for a perpetual license. Must be greater than the current block height if non-zero.
- `scope` — Description of permitted usage (max 128 characters).

**Authorization:** Contract owner or admin.

---

#### `revoke-license`
```
(revoke-license (license-id uint)) -> (response bool uint)
```
Marks a license as revoked. Revoked licenses fail `verify-license` and `has-valid-license-for` checks.

**Parameters**
- `license-id` — The ID of the license to revoke.

**Authorization:** Contract owner or admin.

---

#### `get-license` (read-only)
```
(get-license (license-id uint)) -> (response (optional license) uint)
```
Returns the full license record for a given license ID, or `none` if it does not exist. No clearance restrictions.

---

#### `verify-license` (read-only)
```
(verify-license (license-id uint)) -> (response bool uint)
```
Checks whether a license is currently valid. Returns `(ok true)` if the license exists, has not been revoked, and has not expired. Returns the relevant error code otherwise.

---

#### `has-valid-license-for` (read-only)
```
(has-valid-license-for (license-id uint)) -> (response bool uint)
```
Checks whether the calling principal holds a specific valid license. Returns `ERR-NOT-AUTHORIZED` if the license belongs to a different principal.

---

#### `get-license-count` (read-only)
```
(get-license-count (who principal)) -> (response uint uint)
```
Returns the total number of licenses ever issued to a given principal.

---

### Incident Reporting

#### `report-incident`
```
(report-incident
  (title      (string-ascii 128))
  (severity   uint)
  (record-ref uint)
  (summary    (string-ascii 256))) -> (response uint uint)
```
Files a new incident report. Returns the assigned incident ID.

**Parameters**
- `title` — Short title for the incident (non-empty, max 128 characters).
- `severity` — Severity rating: `1` = low, `2` = medium, `3` = high, `4` = critical.
- `record-ref` — ID of an associated IP record. Pass `u0` if there is no related record.
- `summary` — Detailed description of the incident (max 256 characters).

**Authorization:** OPERATOR (tier 2) or higher clearance required.

---

#### `resolve-incident`
```
(resolve-incident (incident-id uint)) -> (response bool uint)
```
Marks an incident as resolved (RETIRED status), recording the block height at resolution. Only ACTIVE incidents can be resolved.

**Parameters**
- `incident-id` — The ID of the incident to resolve.

**Authorization:** OPERATOR (tier 2) or higher clearance required.

---

#### `get-incident` (read-only)
```
(get-incident (incident-id uint)) -> (response (optional incident) uint)
```
Returns the incident record for a given ID. Returns `none` if the ID does not exist.

**Authorization:** ANALYST (tier 1) or higher clearance required.

---

### Access Gate Helpers

#### `can-access-record` (read-only)
```
(can-access-record (record-id uint)) -> (response bool uint)
```
Returns `(ok true)` if the calling principal currently satisfies all conditions to read the given record: the principal is not revoked, their effective tier meets the record's `min-tier`, and the record is not REDACTED. Returns `ERR-NOT-FOUND` if the record does not exist.

---

### Audit Log

#### `get-audit-entry` (read-only)
```
(get-audit-entry (seq-num uint)) -> (response (optional entry) uint)
```
Returns a single audit log entry identified by its global sequence number. Entries record the acting principal, the action string, the target resource ID, and the block height.

**Authorization:** ANALYST (tier 1) or higher clearance required.

---

#### `get-audit-seq` (read-only)
```
(get-audit-seq) -> (response uint uint)
```
Returns the current global audit sequence counter, which equals the total number of audited actions recorded since deployment.

---

### Statistics

#### `get-record-count` (read-only)
```
(get-record-count) -> (response uint uint)
```
Returns the total number of IP records created.

---

#### `get-license-total` (read-only)
```
(get-license-total) -> (response uint uint)
```
Returns the total number of licenses ever issued.

---

#### `get-incident-count` (read-only)
```
(get-incident-count) -> (response uint uint)
```
Returns the total number of incident reports filed.

---

## Data Structures

### IP Record

| Field         | Type                  | Description                                         |
|---------------|-----------------------|-----------------------------------------------------|
| `title`       | string-ascii 128      | Human-readable name for the cybersecurity method    |
| `category`    | uint                  | Record category (1-5)                               |
| `status`      | uint                  | Current status (DRAFT/ACTIVE/RETIRED/REDACTED)      |
| `min-tier`    | uint                  | Minimum clearance tier to view full content (0-5)   |
| `author`      | principal             | Creator's Stacks address                            |
| `created-at`  | uint                  | Block height at creation                            |
| `updated-at`  | uint                  | Block height of last modification                   |
| `version`     | uint                  | Monotonically increasing version counter            |
| `hash-ref`    | string-ascii 64       | SHA-256 hex digest of the off-chain payload         |
| `description` | string-ascii 256      | Plain-text description                              |
| `tags`        | string-ascii 128      | Classification tags                                 |

### License

| Field        | Type             | Description                                              |
|--------------|------------------|----------------------------------------------------------|
| `record-id`  | uint             | ID of the licensed IP record                             |
| `licensee`   | principal        | Principal granted the license                            |
| `issued-by`  | principal        | Admin or owner who issued the license                    |
| `issued-at`  | uint             | Block height at issuance                                 |
| `expires-at` | uint             | Expiry block height; `0` means perpetual                 |
| `revoked`    | bool             | Whether the license has been administratively revoked    |
| `scope`      | string-ascii 128 | Description of permitted usage                           |

### Incident Report

| Field         | Type             | Description                                          |
|---------------|------------------|------------------------------------------------------|
| `title`       | string-ascii 128 | Short title                                          |
| `severity`    | uint             | 1=low, 2=medium, 3=high, 4=critical                  |
| `record-ref`  | uint             | Linked IP record ID; `0` if none                     |
| `reporter`    | principal        | Principal who filed the report                       |
| `reported-at` | uint             | Block height when filed                              |
| `resolved-at` | uint             | Block height when resolved; `0` if still open        |
| `status`      | uint             | ACTIVE while open, RETIRED when resolved             |
| `summary`     | string-ascii 256 | Detailed description                                 |

### Audit Log Entry

| Field       | Type            | Description                              |
|-------------|-----------------|------------------------------------------|
| `actor`     | principal       | Principal who performed the action       |
| `action`    | string-ascii 64 | Action identifier string                 |
| `target-id` | uint            | ID of the affected resource; `0` if N/A  |
| `at`        | uint            | Block height when the action occurred    |

---

## Installation

### Prerequisites

- [Node.js](https://nodejs.org/) 18 or later
- [Clarinet](https://github.com/hirosystems/clarinet) 2.x

### Install Clarinet

```bash
brew install clarinet
```

Or using the installer script:

```bash
curl -L https://install.clarinet.dev | sh
```

Verify the installation:

```bash
clarinet --version
```

### Project Setup

Clone or initialize the project:

```bash
git clone <repository-url>
cd bastion-ip
```

If starting from scratch, initialize a new Clarinet project and place the contract in the contracts directory:

```bash
clarinet new bastion-ip
cd bastion-ip
```

Copy `bastion-ip.clar` into `contracts/bastion-ip.clar`, then register it in `Clarinet.toml`:

```toml
[contracts.bastion-ip]
path = "contracts/bastion-ip.clar"
clarity_version = 2
epoch = "2.5"
```

### Run Tests

```bash
clarinet check          # type-check and lint the contract
clarinet test           # run the Deno test suite
clarinet console        # open an interactive REPL
```

---

## Deployment

### Local Development Network

Start a local Stacks devnet:

```bash
clarinet integrate
```

This spins up a local Bitcoin and Stacks node with the contract automatically deployed to the address configured in `Clarinet.toml`.

### Testnet Deployment

1. Configure your deployer wallet in `settings/Testnet.toml`.
2. Fund the address with testnet STX from the [Stacks faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).
3. Deploy using the Stacks CLI:

```bash
npm install -g @stacks/cli
stx deploy_contract bastion-ip contracts/bastion-ip.clar \
  --testnet \
  --fee 2000 \
  --nonce <NONCE> \
  --privateKey <DEPLOYER_PRIVATE_KEY>
```

Or using Clarinet's broadcast integration:

```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

### Mainnet Deployment

Replace `--testnet` with `--mainnet` in the commands above and ensure the deployer wallet holds sufficient STX for transaction fees. Review contract constants — specifically `CONTRACT-OWNER` — before deploying, as the deploying principal permanently becomes the owner with irreplaceable CLASSIFIED bootstrap clearance.

---

## Usage Examples

The following examples use the Clarinet console (`clarinet console`) or can be adapted for use with the Stacks.js SDK.

### Grant Clearance to an Analyst

```clarity
(contract-call? .bastion-ip grant-clearance
  'ST1ANALYST000000000000000000000000000
  u1
  "Threat intel team member"
)
```

### Create and Activate an IP Record

```clarity
;; Create a draft record
(contract-call? .bastion-ip create-record
  "CVE-2024-001 Detection Signature"
  u1
  u2
  "a3f1c2e9b4d07f5a1e8c3b6d92a7f4e1c5b8d0e2f6a9c3b7d4e0f1a2b5c8d9e3"
  "Behavioral detection signature for CVE-2024-001 lateral movement pattern."
  "threat-detection,lateral-movement,network"
)

;; Activate the record (returns record ID, e.g. u1)
(contract-call? .bastion-ip activate-record u1)
```

### Issue a Time-Bounded License

```clarity
;; Issue a license expiring at block 150000
(contract-call? .bastion-ip issue-license
  u1
  'ST1CONTRACTOR0000000000000000000000000
  u150000
  "Research use only - non-commercial"
)
```

### Verify a License

```clarity
(contract-call? .bastion-ip verify-license u1)
```

### File an Incident Report

```clarity
(contract-call? .bastion-ip report-incident
  "Active exploitation of CVE-2024-001 detected in prod"
  u4
  u1
  "Lateral movement signature matched 47 times in 6-hour window on segment 10.0.1.0/24."
)
```

### Read Audit Log Entries

```clarity
;; Get total entries
(contract-call? .bastion-ip get-audit-seq)

;; Read entry number 1
(contract-call? .bastion-ip get-audit-entry u1)
```

---

## Security Considerations

**Contract owner key custody.** The deploying principal holds bootstrap CLASSIFIED clearance and is the sole authority for granting tier-5 access, redacting records, storing classified payloads, and reinstating revoked principals. Compromise of this key is catastrophic. Use a hardware wallet or a multi-sig scheme to control the deployer address.

**Off-chain payload security.** Sensitive content is stored off-chain. The `hash-ref` field provides integrity verification but not confidentiality. Classified payloads must be encrypted before storage, and key management for the `encryption-id` scheme is entirely the operator's responsibility.

**Clearance does not equal license.** Holding a clearance tier only governs what records a principal can read through the access gate. Commercial use rights are separately governed by the license system. Operators should issue licenses independently of clearance grants.

**Revocation is immediate but not retroactive.** Placing a principal on the revocation list immediately reduces their effective tier to zero, preventing future reads. It does not invalidate previously read data or previously issued licenses held by that principal.

**Audit log is append-only but not deletion-proof at the map level.** The audit log is implemented as a `define-map` keyed by a monotonically increasing sequence number. While no contract function deletes entries, future contract upgrades (if the owner deploys a replacement) could alter this behavior. The sequence counter provides a tamper-evident check for gaps.

**Admin privilege scope.** Admins can grant clearance up to tier 4, issue and revoke licenses, create and manage records, and file or resolve incidents. Admins cannot grant CLASSIFIED access, redact records, store classified payloads, or reinstate revoked principals. Limit admin grants to the minimum necessary set of principals.