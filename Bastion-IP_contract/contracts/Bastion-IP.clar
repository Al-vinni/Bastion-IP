;; title: Bastion-IP
;; version: 1.0.0
;; summary: Cybersecurity method IP registry with classified-tier access controls
;; description: Threat detection algorithms, penetration techniques, and defense
;;   architectures stored as on-chain IP records with tiered clearance enforcement,
;;   license management, and incident reporting.

;; ===== ACCESS TIERS =====
;; 0 - PUBLIC     : read-only access to non-sensitive metadata
;; 1 - ANALYST    : read access to threat signatures and detection methods
;; 2 - OPERATOR   : read/write for active threat feeds and incident reports
;; 3 - RESEARCHER : access to penetration technique records
;; 4 - ARCHITECT  : access to defense architecture blueprints
;; 5 - CLASSIFIED : full access including top-secret algorithm payloads

;; ===== CONSTANTS =====

(define-constant CONTRACT-OWNER tx-sender)

(define-constant TIER-PUBLIC       u0)
(define-constant TIER-ANALYST      u1)
(define-constant TIER-OPERATOR     u2)
(define-constant TIER-RESEARCHER   u3)
(define-constant TIER-ARCHITECT    u4)
(define-constant TIER-CLASSIFIED   u5)

(define-constant CATEGORY-THREAT-DETECTION  u1)
(define-constant CATEGORY-PENTEST-TECHNIQUE u2)
(define-constant CATEGORY-DEFENSE-ARCH      u3)
(define-constant CATEGORY-INCIDENT-REPORT   u4)
(define-constant CATEGORY-ALGORITHM         u5)

(define-constant STATUS-ACTIVE   u1)
(define-constant STATUS-RETIRED  u2)
(define-constant STATUS-DRAFT    u3)
(define-constant STATUS-REDACTED u4)

;; Error codes
(define-constant ERR-NOT-AUTHORIZED         (err u100))
(define-constant ERR-NOT-FOUND              (err u101))
(define-constant ERR-ALREADY-EXISTS         (err u102))
(define-constant ERR-INVALID-TIER           (err u103))
(define-constant ERR-INVALID-CATEGORY       (err u104))
(define-constant ERR-INVALID-STATUS         (err u105))
(define-constant ERR-INVALID-INPUT          (err u106))
(define-constant ERR-RECORD-RETIRED         (err u107))
(define-constant ERR-INSUFFICIENT-CLEARANCE (err u108))
(define-constant ERR-OWNER-ONLY             (err u109))
(define-constant ERR-REVOCATION-EXISTS      (err u110))
(define-constant ERR-SELF-GRANT             (err u111))
(define-constant ERR-LICENSE-NOT-FOUND      (err u112))
(define-constant ERR-LICENSE-EXPIRED        (err u113))
(define-constant ERR-LICENSE-REVOKED        (err u114))

;; ===== DATA VARS =====

;; Sequential ID counters
(define-data-var next-record-id  uint u1)
(define-data-var next-license-id uint u1)
(define-data-var next-incident-id uint u1)
(define-data-var audit-seq       uint u0)

;; ===== DATA MAPS =====

;; Administrator registry -- principals with admin rights
(define-map admins principal bool)

;; Clearance registry -- maps principal -> access tier (0-5)
(define-map clearance-levels
  principal
  {
    tier:       uint,
    granted-by: principal,
    granted-at: uint,
    notes:      (string-ascii 128)
  }
)

;; Revocation list -- revoked principals lose all access regardless of tier
(define-map revocations
  principal
  {
    revoked-by: principal,
    revoked-at: uint,
    reason:     (string-ascii 128)
  }
)

;; IP Record -- core cybersecurity method entry
(define-map ip-records
  uint  ;; record-id
  {
    title:       (string-ascii 128),
    category:    uint,
    status:      uint,
    min-tier:    uint,
    author:      principal,
    created-at:  uint,
    updated-at:  uint,
    version:     uint,
    hash-ref:    (string-ascii 64),   ;; SHA-256 hex digest of off-chain payload
    description: (string-ascii 256),
    tags:        (string-ascii 128)
  }
)

;; Classified payload index -- TIER-CLASSIFIED eyes only
(define-map classified-payloads
  uint  ;; record-id
  {
    payload-ref:   (string-ascii 128),  ;; reference/URI to encrypted off-chain data
    encryption-id: (string-ascii 64),
    stored-at:     uint,
    stored-by:     principal
  }
)

;; License registry
(define-map licenses
  uint  ;; license-id
  {
    record-id:  uint,
    licensee:   principal,
    issued-by:  principal,
    issued-at:  uint,
    expires-at: uint,   ;; 0 = perpetual
    revoked:    bool,
    scope:      (string-ascii 128)
  }
)

;; Per-principal license count (for UI enumeration)
(define-map principal-license-count principal uint)

;; Incident report registry
(define-map incidents
  uint  ;; incident-id
  {
    title:       (string-ascii 128),
    severity:    uint,   ;; 1=low 2=medium 3=high 4=critical
    record-ref:  uint,   ;; linked IP record id (0 = none)
    reporter:    principal,
    reported-at: uint,
    resolved-at: uint,   ;; 0 = unresolved
    status:      uint,
    summary:     (string-ascii 256)
  }
)

;; Append-only audit log keyed by global sequence number
(define-map audit-log
  uint
  {
    actor:     principal,
    action:    (string-ascii 64),
    target-id: uint,
    at:        uint
  }
)

;; ===== PRIVATE HELPERS =====

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-admin)
  (default-to false (map-get? admins tx-sender))
)

(define-private (is-owner-or-admin)
  (or (is-owner) (is-admin))
)

(define-private (is-revoked (who principal))
  (is-some (map-get? revocations who))
)

(define-private (get-tier (who principal))
  (if (is-revoked who)
    u0
    (match (map-get? clearance-levels who)
      entry (get tier entry)
      u0
    )
  )
)

(define-private (has-clearance (who principal) (required-tier uint))
  (>= (get-tier who) required-tier)
)

(define-private (valid-tier (t uint))
  (<= t u5)
)

(define-private (valid-category (c uint))
  (and (>= c u1) (<= c u5))
)

(define-private (valid-severity (s uint))
  (and (>= s u1) (<= s u4))
)

(define-private (emit-audit (action (string-ascii 64)) (target-id uint))
  (let ((seq (+ (var-get audit-seq) u1)))
    (var-set audit-seq seq)
    (map-set audit-log seq
      {
        actor:     tx-sender,
        action:    action,
        target-id: target-id,
        at:        stacks-block-height
      }
    )
  )
)

;; ===== ADMIN MANAGEMENT =====

(define-public (add-admin (new-admin principal))
  (begin
    (asserts! (is-owner) ERR-OWNER-ONLY)
    (asserts! (not (is-eq new-admin CONTRACT-OWNER)) ERR-INVALID-INPUT)
    (map-set admins new-admin true)
    (emit-audit "add-admin" u0)
    (ok true)
  )
)

(define-public (remove-admin (target principal))
  (begin
    (asserts! (is-owner) ERR-OWNER-ONLY)
    (map-delete admins target)
    (emit-audit "remove-admin" u0)
    (ok true)
  )
)

(define-read-only (check-admin (who principal))
  (default-to false (map-get? admins who))
)

;; ===== CLEARANCE MANAGEMENT =====

(define-public (grant-clearance
    (principal-to-clear principal)
    (tier uint)
    (notes (string-ascii 128)))
  (begin
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq principal-to-clear tx-sender)) ERR-SELF-GRANT)
    (asserts! (valid-tier tier) ERR-INVALID-TIER)
    ;; Only the contract owner may grant CLASSIFIED tier
    (asserts! (or (is-owner) (< tier TIER-CLASSIFIED)) ERR-OWNER-ONLY)
    (asserts! (not (is-revoked principal-to-clear)) ERR-NOT-AUTHORIZED)
    (map-set clearance-levels principal-to-clear
      {
        tier:       tier,
        granted-by: tx-sender,
        granted-at: stacks-block-height,
        notes:      notes
      }
    )
    (emit-audit "grant-clearance" u0)
    (ok true)
  )
)

(define-public (revoke-clearance (target principal) (reason (string-ascii 128)))
  (begin
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq target CONTRACT-OWNER)) ERR-INVALID-INPUT)
    (asserts! (not (is-revoked target)) ERR-REVOCATION-EXISTS)
    (map-set revocations target
      {
        revoked-by: tx-sender,
        revoked-at: stacks-block-height,
        reason:     reason
      }
    )
    (emit-audit "revoke-clearance" u0)
    (ok true)
  )
)

(define-public (reinstate-clearance (target principal))
  (begin
    (asserts! (is-owner) ERR-OWNER-ONLY)
    (map-delete revocations target)
    (emit-audit "reinstate-clearance" u0)
    (ok true)
  )
)

(define-read-only (get-clearance (who principal))
  (if (is-revoked who)
    (ok { tier: u0, granted-by: CONTRACT-OWNER, granted-at: u0, notes: "REVOKED" })
    (match (map-get? clearance-levels who)
      entry (ok entry)
      (ok { tier: u0, granted-by: CONTRACT-OWNER, granted-at: u0, notes: "none" })
    )
  )
)

(define-read-only (get-effective-tier (who principal))
  (ok (get-tier who))
)

(define-read-only (check-revocation (who principal))
  (ok (map-get? revocations who))
)

;; ===== IP RECORD MANAGEMENT =====

(define-public (create-record
    (title       (string-ascii 128))
    (category    uint)
    (min-tier    uint)
    (hash-ref    (string-ascii 64))
    (description (string-ascii 256))
    (tags        (string-ascii 128)))
  (let ((id (var-get next-record-id)))
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (valid-category category) ERR-INVALID-CATEGORY)
    (asserts! (valid-tier min-tier) ERR-INVALID-TIER)
    (asserts! (> (len title) u0) ERR-INVALID-INPUT)
    (asserts! (> (len hash-ref) u0) ERR-INVALID-INPUT)
    (map-set ip-records id
      {
        title:       title,
        category:    category,
        status:      STATUS-DRAFT,
        min-tier:    min-tier,
        author:      tx-sender,
        created-at:  stacks-block-height,
        updated-at:  stacks-block-height,
        version:     u1,
        hash-ref:    hash-ref,
        description: description,
        tags:        tags
      }
    )
    (var-set next-record-id (+ id u1))
    (emit-audit "create-record" id)
    (ok id)
  )
)

(define-public (activate-record (record-id uint))
  (let ((record (unwrap! (map-get? ip-records record-id) ERR-NOT-FOUND)))
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status record) STATUS-DRAFT) ERR-INVALID-STATUS)
    (map-set ip-records record-id
      (merge record { status: STATUS-ACTIVE, updated-at: stacks-block-height })
    )
    (emit-audit "activate-record" record-id)
    (ok true)
  )
)

(define-public (retire-record (record-id uint))
  (let ((record (unwrap! (map-get? ip-records record-id) ERR-NOT-FOUND)))
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (map-set ip-records record-id
      (merge record { status: STATUS-RETIRED, updated-at: stacks-block-height })
    )
    (emit-audit "retire-record" record-id)
    (ok true)
  )
)

(define-public (redact-record (record-id uint))
  (let ((record (unwrap! (map-get? ip-records record-id) ERR-NOT-FOUND)))
    (asserts! (is-owner) ERR-OWNER-ONLY)
    (map-set ip-records record-id
      (merge record { status: STATUS-REDACTED, updated-at: stacks-block-height })
    )
    (emit-audit "redact-record" record-id)
    (ok true)
  )
)

(define-public (update-record-hash (record-id uint) (new-hash (string-ascii 64)))
  (let ((record (unwrap! (map-get? ip-records record-id) ERR-NOT-FOUND)))
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq (get status record) STATUS-RETIRED)) ERR-RECORD-RETIRED)
    (asserts! (> (len new-hash) u0) ERR-INVALID-INPUT)
    (map-set ip-records record-id
      (merge record
        {
          hash-ref:   new-hash,
          updated-at: stacks-block-height,
          version:    (+ (get version record) u1)
        }
      )
    )
    (emit-audit "update-record-hash" record-id)
    (ok true)
  )
)

(define-public (update-record-tier (record-id uint) (new-min-tier uint))
  (let ((record (unwrap! (map-get? ip-records record-id) ERR-NOT-FOUND)))
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (valid-tier new-min-tier) ERR-INVALID-TIER)
    (map-set ip-records record-id
      (merge record { min-tier: new-min-tier, updated-at: stacks-block-height })
    )
    (emit-audit "update-record-tier" record-id)
    (ok true)
  )
)

;; Read an IP record -- returns redacted stub if caller lacks required clearance
(define-read-only (get-record (record-id uint))
  (match (map-get? ip-records record-id)
    record
      (if (has-clearance tx-sender (get min-tier record))
        (ok (some record))
        (ok (some {
          title:       "-- CLASSIFIED --",
          category:    (get category record),
          status:      (get status record),
          min-tier:    (get min-tier record),
          author:      (get author record),
          created-at:  (get created-at record),
          updated-at:  (get updated-at record),
          version:     (get version record),
          hash-ref:    "-- CLASSIFIED --",
          description: "Insufficient clearance to view this record.",
          tags:        ""
        }))
      )
    (ok none)
  )
)

;; Public metadata -- always visible regardless of tier
(define-read-only (get-record-metadata (record-id uint))
  (match (map-get? ip-records record-id)
    record
      (ok (some {
        category:   (get category record),
        status:     (get status record),
        min-tier:   (get min-tier record),
        created-at: (get created-at record),
        updated-at: (get updated-at record),
        version:    (get version record)
      }))
    (ok none)
  )
)

;; ===== CLASSIFIED PAYLOAD MANAGEMENT =====

;; Store an encrypted-payload reference for a record (owner only)
(define-public (store-classified-payload
    (record-id     uint)
    (payload-ref   (string-ascii 128))
    (encryption-id (string-ascii 64)))
  (begin
    (asserts! (is-owner) ERR-OWNER-ONLY)
    (asserts! (is-some (map-get? ip-records record-id)) ERR-NOT-FOUND)
    (asserts! (> (len payload-ref) u0) ERR-INVALID-INPUT)
    (asserts! (> (len encryption-id) u0) ERR-INVALID-INPUT)
    (map-set classified-payloads record-id
      {
        payload-ref:   payload-ref,
        encryption-id: encryption-id,
        stored-at:     stacks-block-height,
        stored-by:     tx-sender
      }
    )
    (emit-audit "store-classified-payload" record-id)
    (ok true)
  )
)

;; Retrieve classified payload -- TIER-CLASSIFIED required
(define-read-only (get-classified-payload (record-id uint))
  (begin
    (asserts! (has-clearance tx-sender TIER-CLASSIFIED) ERR-INSUFFICIENT-CLEARANCE)
    (match (map-get? classified-payloads record-id)
      entry (ok (some entry))
      (ok none)
    )
  )
)

;; ===== LICENSE MANAGEMENT =====

(define-public (issue-license
    (record-id  uint)
    (licensee   principal)
    (expires-at uint)
    (scope      (string-ascii 128)))
  (let (
    (id     (var-get next-license-id))
    (record (unwrap! (map-get? ip-records record-id) ERR-NOT-FOUND))
    (count  (default-to u0 (map-get? principal-license-count licensee)))
  )
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status record) STATUS-ACTIVE) ERR-INVALID-STATUS)
    (asserts! (not (is-revoked licensee)) ERR-NOT-AUTHORIZED)
    ;; expires-at must be 0 (perpetual) or a future block height
    (asserts!
      (or (is-eq expires-at u0) (> expires-at stacks-block-height))
      ERR-INVALID-INPUT
    )
    (map-set licenses id
      {
        record-id:  record-id,
        licensee:   licensee,
        issued-by:  tx-sender,
        issued-at:  stacks-block-height,
        expires-at: expires-at,
        revoked:    false,
        scope:      scope
      }
    )
    (map-set principal-license-count licensee (+ count u1))
    (var-set next-license-id (+ id u1))
    (emit-audit "issue-license" id)
    (ok id)
  )
)

(define-public (revoke-license (license-id uint))
  (let ((lic (unwrap! (map-get? licenses license-id) ERR-LICENSE-NOT-FOUND)))
    (asserts! (is-owner-or-admin) ERR-NOT-AUTHORIZED)
    (asserts! (not (get revoked lic)) ERR-LICENSE-REVOKED)
    (map-set licenses license-id (merge lic { revoked: true }))
    (emit-audit "revoke-license" license-id)
    (ok true)
  )
)

(define-read-only (get-license (license-id uint))
  (match (map-get? licenses license-id)
    lic (ok (some lic))
    (ok none)
  )
)

;; Verify a license is currently valid (not revoked, not expired)
(define-read-only (verify-license (license-id uint))
  (match (map-get? licenses license-id)
    lic
      (if (get revoked lic)
        ERR-LICENSE-REVOKED
        (if (and
              (not (is-eq (get expires-at lic) u0))
              (< (get expires-at lic) stacks-block-height))
          ERR-LICENSE-EXPIRED
          (ok true)
        )
      )
    ERR-LICENSE-NOT-FOUND
  )
)

;; Check that the calling principal holds a valid license for record-id
(define-read-only (has-valid-license-for (license-id uint))
  (match (map-get? licenses license-id)
    lic
      (if (not (is-eq (get licensee lic) tx-sender))
        ERR-NOT-AUTHORIZED
        (if (get revoked lic)
          ERR-LICENSE-REVOKED
          (if (and
                (not (is-eq (get expires-at lic) u0))
                (< (get expires-at lic) stacks-block-height))
            ERR-LICENSE-EXPIRED
            (ok true)
          )
        )
      )
    ERR-LICENSE-NOT-FOUND
  )
)

(define-read-only (get-license-count (who principal))
  (ok (default-to u0 (map-get? principal-license-count who)))
)

;; ===== INCIDENT REPORTING =====

(define-public (report-incident
    (title      (string-ascii 128))
    (severity   uint)
    (record-ref uint)
    (summary    (string-ascii 256)))
  (let ((id (var-get next-incident-id)))
    (asserts! (has-clearance tx-sender TIER-OPERATOR) ERR-INSUFFICIENT-CLEARANCE)
    (asserts! (valid-severity severity) ERR-INVALID-INPUT)
    (asserts! (> (len title) u0) ERR-INVALID-INPUT)
    ;; record-ref 0 = no linked record; otherwise it must exist
    (asserts!
      (or (is-eq record-ref u0) (is-some (map-get? ip-records record-ref)))
      ERR-NOT-FOUND
    )
    (map-set incidents id
      {
        title:       title,
        severity:    severity,
        record-ref:  record-ref,
        reporter:    tx-sender,
        reported-at: stacks-block-height,
        resolved-at: u0,
        status:      STATUS-ACTIVE,
        summary:     summary
      }
    )
    (var-set next-incident-id (+ id u1))
    (emit-audit "report-incident" id)
    (ok id)
  )
)

(define-public (resolve-incident (incident-id uint))
  (let ((incident (unwrap! (map-get? incidents incident-id) ERR-NOT-FOUND)))
    (asserts! (has-clearance tx-sender TIER-OPERATOR) ERR-INSUFFICIENT-CLEARANCE)
    (asserts! (is-eq (get status incident) STATUS-ACTIVE) ERR-INVALID-STATUS)
    (map-set incidents incident-id
      (merge incident
        { status: STATUS-RETIRED, resolved-at: stacks-block-height }
      )
    )
    (emit-audit "resolve-incident" incident-id)
    (ok true)
  )
)

;; Read incident -- requires at least ANALYST clearance
(define-read-only (get-incident (incident-id uint))
  (begin
    (asserts! (has-clearance tx-sender TIER-ANALYST) ERR-INSUFFICIENT-CLEARANCE)
    (match (map-get? incidents incident-id)
      inc (ok (some inc))
      (ok none)
    )
  )
)

;; ===== ACCESS GATE HELPERS =====

;; Returns true if the caller may currently read the given record
(define-read-only (can-access-record (record-id uint))
  (match (map-get? ip-records record-id)
    record
      (ok (and
        (not (is-revoked tx-sender))
        (has-clearance tx-sender (get min-tier record))
        (not (is-eq (get status record) STATUS-REDACTED))
      ))
    ERR-NOT-FOUND
  )
)

;; ===== AUDIT LOG ACCESS =====

;; Retrieve a single audit entry -- requires ANALYST clearance
(define-read-only (get-audit-entry (seq-num uint))
  (begin
    (asserts! (has-clearance tx-sender TIER-ANALYST) ERR-INSUFFICIENT-CLEARANCE)
    (match (map-get? audit-log seq-num)
      entry (ok (some entry))
      (ok none)
    )
  )
)

(define-read-only (get-audit-seq)
  (ok (var-get audit-seq))
)

;; ===== COUNTERS / STATS =====

(define-read-only (get-record-count)
  (ok (- (var-get next-record-id) u1))
)

(define-read-only (get-license-total)
  (ok (- (var-get next-license-id) u1))
)

(define-read-only (get-incident-count)
  (ok (- (var-get next-incident-id) u1))
)

;; ===== CONTRACT INITIALIZATION =====
;; Bootstrap the deploying principal with CLASSIFIED clearance.

(map-set clearance-levels CONTRACT-OWNER
  {
    tier:       TIER-CLASSIFIED,
    granted-by: CONTRACT-OWNER,
    granted-at: u0,
    notes:      "Contract owner - bootstrap clearance"
  }
)
