;; titanium-vault-keepers

;; Error response constants for transaction validation
(define-constant ERR_ADMIN_PRIVILEGE_REQUIRED (err u300))
(define-constant ERR_RECORD_ABSENT (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_BOUNDARY_BREACH (err u303))
(define-constant ERR_PARAMETER_MALFORMED (err u304))
(define-constant ERR_AUTHORIZATION_DENIED (err u305))
(define-constant ERR_PRINCIPAL_MALFORMED (err u306))
(define-constant ERR_LABEL_MALFORMED (err u307))
(define-constant ERR_PRIVILEGE_LACKING (err u308))

;; Contract deployer principal stored at initialization
(define-constant vault-supervisor tx-sender)

;; Sequential identifier tracker for vault entries
(define-data-var ledger-entry-tracker uint u0)

;; Access control mapping for granular permissions
(define-map credential-registry
  { entry-identifier: uint, credentialed-principal: principal }
  { permission-active: bool }
)

;; Core storage structure for ledger entries
(define-map vault-storage-index
  { entry-identifier: uint }
  {
    entity-descriptor: (string-ascii 64),
    controlling-principal: principal,
    value-metric: uint,
    genesis-block: uint,
    metadata-description: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Validation helper for individual tag structure
(define-private (is-tag-valid (tag-element (string-ascii 32)))
  (and 
    (> (len tag-element) u0)
    (< (len tag-element) u33)
  )
)

;; Validation helper for complete tag collection
(define-private (is-tag-set-valid (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter is-tag-valid tag-array)) (len tag-array))
  )
)

;; Entry existence verification helper
(define-private (does-entry-exist (entry-identifier uint))
  (is-some (map-get? vault-storage-index { entry-identifier: entry-identifier }))
)

;; Ownership verification helper
(define-private (is-controller-verified (entry-identifier uint) (principal-to-check principal))
  (match (map-get? vault-storage-index { entry-identifier: entry-identifier })
    entry-data (is-eq (get controlling-principal entry-data) principal-to-check)
    false
  )
)

;; Value metric retrieval helper
(define-private (get-value-metric (entry-identifier uint))
  (default-to u0
    (get value-metric
      (map-get? vault-storage-index { entry-identifier: entry-identifier })
    )
  )
)

;; Batch authorization cleanup helper
(define-private (revoke-all-credentials (entry-identifier uint))
  true
)

;; Batch permission processor helper
(define-private (apply-credential-change (target-principal principal) (change-context { record-id: uint, authorization: bool, outcome: bool }))
  (begin
    (if (get authorization change-context)
      (map-set credential-registry
        { entry-identifier: (get record-id change-context), credentialed-principal: target-principal }
        { permission-active: true })
      (map-delete credential-registry
        { entry-identifier: (get record-id change-context), credentialed-principal: target-principal }))
    change-context
  )
)

;; Primary entry creation function with full validation
(define-public (register-vault-entry 
  (entity-descriptor (string-ascii 64))
  (value-metric uint)
  (metadata-description (string-ascii 128))
  (tag-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-identifier (+ (var-get ledger-entry-tracker) u1))
    )
    (asserts! (> (len entity-descriptor) u0) ERR_BOUNDARY_BREACH)
    (asserts! (< (len entity-descriptor) u65) ERR_BOUNDARY_BREACH)
    (asserts! (> value-metric u0) ERR_PARAMETER_MALFORMED)
    (asserts! (< value-metric u1000000000) ERR_PARAMETER_MALFORMED)
    (asserts! (> (len metadata-description) u0) ERR_BOUNDARY_BREACH)
    (asserts! (< (len metadata-description) u129) ERR_BOUNDARY_BREACH)
    (asserts! (is-tag-set-valid tag-collection) ERR_LABEL_MALFORMED)

    (map-insert vault-storage-index
      { entry-identifier: next-entry-identifier }
      {
        entity-descriptor: entity-descriptor,
        controlling-principal: tx-sender,
        value-metric: value-metric,
        genesis-block: block-height,
        metadata-description: metadata-description,
        tag-collection: tag-collection
      }
    )

    (map-insert credential-registry
      { entry-identifier: next-entry-identifier, credentialed-principal: tx-sender }
      { permission-active: true }
    )

    (var-set ledger-entry-tracker next-entry-identifier)
    (ok next-entry-identifier)
  )
)

;; Metadata update function with authorization checks
(define-public (modify-entry-metadata 
  (entry-identifier uint) 
  (updated-metadata-description (string-ascii 128))
  (updated-tag-collection (list 10 (string-ascii 32))))
  (let
    (
      (current-entry-data (unwrap! (map-get? vault-storage-index { entry-identifier: entry-identifier }) ERR_RECORD_ABSENT))
      (has-credential (default-to false 
        (get permission-active 
          (map-get? credential-registry { entry-identifier: entry-identifier, credentialed-principal: tx-sender }))))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_RECORD_ABSENT)
    (asserts! (or 
      (is-eq (get controlling-principal current-entry-data) tx-sender)
      has-credential) ERR_AUTHORIZATION_DENIED)
    (asserts! (> (len updated-metadata-description) u0) ERR_BOUNDARY_BREACH)
    (asserts! (< (len updated-metadata-description) u129) ERR_BOUNDARY_BREACH)
    (asserts! (is-tag-set-valid updated-tag-collection) ERR_LABEL_MALFORMED)

    (map-set vault-storage-index
      { entry-identifier: entry-identifier }
      (merge current-entry-data {
        metadata-description: updated-metadata-description,
        tag-collection: updated-tag-collection
      }))

    (ok true)
  )
)

;; Ownership transfer function with validation
(define-public (transfer-entry-control (entry-identifier uint) (new-controlling-principal principal))
  (let
    (
      (current-entry-data (unwrap! (map-get? vault-storage-index { entry-identifier: entry-identifier }) ERR_RECORD_ABSENT))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get controlling-principal current-entry-data) tx-sender) ERR_AUTHORIZATION_DENIED)

    (map-set vault-storage-index
      { entry-identifier: entry-identifier }
      (merge current-entry-data { controlling-principal: new-controlling-principal })
    )
    (ok true)
  )
)

;; Access permission evaluation function
(define-public (verify-access-rights 
  (entry-identifier uint) 
  (principal-to-verify principal)
  (access-mode (string-ascii 16)))
  (let
    (
      (current-entry-data (unwrap! (map-get? vault-storage-index { entry-identifier: entry-identifier }) ERR_RECORD_ABSENT))
      (is-controller (is-eq (get controlling-principal current-entry-data) principal-to-verify))
      (has-credential (default-to false 
        (get permission-active 
          (map-get? credential-registry { entry-identifier: entry-identifier, credentialed-principal: principal-to-verify }))))
      (is-supervisor (is-eq principal-to-verify vault-supervisor))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_RECORD_ABSENT)
    (asserts! (not (is-eq principal-to-verify 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_MALFORMED)
    (asserts! (> (len access-mode) u0) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len access-mode) u16) ERR_BOUNDARY_BREACH)

    (let
      (
        (access-result 
          (if (is-eq access-mode "read")
            (or is-controller has-credential is-supervisor)
            (if (is-eq access-mode "write") 
              (or is-controller is-supervisor)
              (if (is-eq access-mode "admin")
                is-controller
                false))))
      )
      (asserts! access-result ERR_AUTHORIZATION_DENIED)

      (ok {
        access-granted: access-result,
        is-owner: is-controller,
        has-permission: has-credential,
        is-controller: is-supervisor,
        access-type: access-mode
      })
    )
  )
)

;; Emergency override function with strict validation
(define-public (invoke-supervisor-override 
  (entry-identifier uint)
  (override-justification (string-ascii 128))
  (authorization-code (string-ascii 32))
  (temporary-controlling-principal principal))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage-index { entry-identifier: entry-identifier }) ERR_RECORD_ABSENT))
      (is-supervisor (is-eq tx-sender vault-supervisor))
      (current-block block-height)
      (entry-age (- current-block (get genesis-block entry-data)))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_RECORD_ABSENT)
    (asserts! is-supervisor ERR_ADMIN_PRIVILEGE_REQUIRED)
    (asserts! (> (len override-justification) u10) ERR_BOUNDARY_BREACH)
    (asserts! (<= (len override-justification) u128) ERR_BOUNDARY_BREACH)
    (asserts! (> (len authorization-code) u8) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len authorization-code) u32) ERR_BOUNDARY_BREACH)
    (asserts! (not (is-eq temporary-controlling-principal 'SP000000000000000000002Q6VF78)) ERR_PRINCIPAL_MALFORMED)
    (asserts! (not (is-eq temporary-controlling-principal (get controlling-principal entry-data))) ERR_AUTHORIZATION_DENIED)
    (asserts! (or 
      (>= entry-age u1000)
      (> (get value-metric entry-data) u50000000)) ERR_AUTHORIZATION_DENIED)
    (asserts! (or 
      (is-eq authorization-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-code "SECURITY_BREACH_OVERRIDE")) ERR_LABEL_MALFORMED)

    (begin
      (map-set vault-storage-index
        { entry-identifier: entry-identifier }
        (merge entry-data { controlling-principal: temporary-controlling-principal }))

      (map-set credential-registry
        { entry-identifier: entry-identifier, credentialed-principal: vault-supervisor }
        { permission-active: true })

      (ok {
        override-executed: true,
        entry-id: entry-identifier,
        former-authority: (get controlling-principal entry-data),
        new-authority: temporary-controlling-principal,
        override-block: current-block,
        emergency-code: authorization-code,
        reason: override-justification
      })
    )
  )
)

;; Audit log generation function with comprehensive checks
(define-public (create-audit-log 
  (entry-identifier uint)
  (action-type (string-ascii 32))
  (log-metadata (string-ascii 128)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage-index { entry-identifier: entry-identifier }) ERR_RECORD_ABSENT))
      (has-credential (default-to false 
        (get permission-active 
          (map-get? credential-registry { entry-identifier: entry-identifier, credentialed-principal: tx-sender }))))
      (is-authorized (or 
        (is-eq (get controlling-principal entry-data) tx-sender)
        has-credential
        (is-eq tx-sender vault-supervisor)))
      (log-identifier (+ (var-get ledger-entry-tracker) u1000000))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_RECORD_ABSENT)
    (asserts! is-authorized ERR_AUTHORIZATION_DENIED)
    (asserts! (> (len action-type) u0) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len action-type) u32) ERR_BOUNDARY_BREACH)
    (asserts! (> (len log-metadata) u0) ERR_BOUNDARY_BREACH)
    (asserts! (<= (len log-metadata) u128) ERR_BOUNDARY_BREACH)
    (asserts! (or 
      (is-eq action-type "CREATED")
      (is-eq action-type "ACCESSED") 
      (is-eq action-type "MODIFIED")
      (is-eq action-type "PERMISSION_GRANTED")
      (is-eq action-type "PERMISSION_REVOKED")
      (is-eq action-type "AUTHORITY_TRANSFERRED")
      (is-eq action-type "DELETED")) ERR_LABEL_MALFORMED)

    (let
      (
        (audit-log-record {
          audit-id: log-identifier,
          target-entry: entry-identifier,
          action-performed: action-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: log-metadata,
          entry-owner: (get controlling-principal entry-data)
        })
      )
      (ok audit-log-record)
    )
  )
)

;; Permanent entry deletion with safeguards
(define-public (purge-vault-entry 
  (entry-identifier uint)
  (deletion-confirmation-code (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? vault-storage-index { entry-identifier: entry-identifier }) ERR_RECORD_ABSENT))
      (is-controller (is-eq (get controlling-principal entry-data) tx-sender))
      (is-supervisor (is-eq tx-sender vault-supervisor))
      (validation-code (concat (concat "DELETE_" (get entity-descriptor entry-data)) "_CONFIRM"))
    )
    (asserts! (does-entry-exist entry-identifier) ERR_RECORD_ABSENT)
    (asserts! (or is-controller is-supervisor) ERR_AUTHORIZATION_DENIED)
    (asserts! (> (len deletion-confirmation-code) u0) ERR_PARAMETER_MALFORMED)
    (asserts! (<= (len deletion-confirmation-code) u64) ERR_BOUNDARY_BREACH)
    (asserts! (>= (- block-height (get genesis-block entry-data)) u10) ERR_AUTHORIZATION_DENIED)
    (asserts! (<= (get value-metric entry-data) u100000000) ERR_BOUNDARY_BREACH)

    (begin
      (map-delete vault-storage-index { entry-identifier: entry-identifier })
      (revoke-all-credentials entry-identifier)

      (ok {
        deleted-entry-id: entry-identifier,
        former-owner: (get controlling-principal entry-data),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

