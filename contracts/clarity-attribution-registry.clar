;; scriprism-attribution-engine

;; Principal who initialized this contract
(define-constant PROTOCOL_INITIALIZER tx-sender)

;; Sequential identifier tracking
(define-data-var record-sequence uint u0)

;; Validation error constants
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_ALREADY_PRESENT (err u402))
(define-constant ERR_STRING_VALIDATION_FAILED (err u403))
(define-constant ERR_NUMERIC_VALIDATION_FAILED (err u404))
(define-constant ERR_ACCESS_DENIED (err u405))
(define-constant ERR_PARAMETER_INVALID (err u406))
(define-constant ERR_OPERATION_DISABLED (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_VERIFICATION_FAILED (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_DUPLICATE_DETECTED (err u411))
(define-constant ERR_COLLECTION_EMPTY (err u412))

;; Storage structure for registry records
(define-map registry-storage
  { record-id: uint }
  {
    record-name: (string-ascii 64),
    record-owner: principal,
    numeric-value: uint,
    block-created: uint,
    geographic-marker: (string-ascii 32),
    detail-text: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; Access control mapping structure
(define-map access-control-storage
  { record-id: uint, authorized-principal: principal }
  { 
    has-access: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; User bookmarks tracking structure
(define-map bookmark-storage
  { bookmark-owner: principal, record-id: uint }
  {
    bookmarked-at: uint,
    last-modified: uint
  }
)


;; Public interface for access granting
(define-public (authorize-principal (record-id uint) (target-principal principal))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership record-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set access-control-storage
      { record-id: record-id, authorized-principal: target-principal }
      { 
        has-access: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public interface for access revocation
(define-public (revoke-principal-access (record-id uint) (target-principal principal))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (access-info (unwrap! (map-get? access-control-storage { record-id: record-id, authorized-principal: target-principal }) ERR_ACCESS_DENIED))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership record-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete access-control-storage { record-id: record-id, authorized-principal: target-principal })
    (if (check-bookmark-status record-id target-principal)
      (map-delete bookmark-storage { bookmark-owner: target-principal, record-id: record-id })
      true
    )
    (ok true)
  )
)

;; Read-only interface for access verification
(define-read-only (query-access-status (record-id uint) (addr principal))
  (ok (verify-access-rights record-id addr))
)

;; Public interface for ownership transfer
(define-public (reassign-record-owner (record-id uint) (recipient-principal principal))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership record-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (validate-principal recipient-principal) ERR_PRINCIPAL_INVALID)

    (map-set registry-storage
      { record-id: record-id }
      (merge record-info { record-owner: recipient-principal })
    )

    (map-set access-control-storage
      { record-id: record-id, authorized-principal: recipient-principal }
      {
        has-access: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public interface for bookmarking
(define-public (add-bookmark (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-access-rights record-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (check-bookmark-status record-id tx-sender)) ERR_DUPLICATE_DETECTED)

    (map-insert bookmark-storage
      { bookmark-owner: tx-sender, record-id: record-id }
      {
        bookmarked-at: block-height,
        last-modified: block-height
      }
    )
    (ok true)
  )
)

;; Public interface for bookmark removal
(define-public (remove-bookmark (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (check-bookmark-status record-id tx-sender) ERR_COLLECTION_EMPTY)

    (map-delete bookmark-storage { bookmark-owner: tx-sender, record-id: record-id })
    (ok true)
  )
)

;; Read-only interface for bookmark status
(define-read-only (query-bookmark-status (record-id uint))
  (ok (check-bookmark-status record-id tx-sender))
)

;; Public interface for code verification operations
(define-public (perform-verified-operation (record-id uint) (verification-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (access-info (unwrap! (map-get? access-control-storage { record-id: record-id, authorized-principal: tx-sender }) ERR_PERMISSION_DENIED))
      (computed-hash (+ record-id block-height (get numeric-value record-info)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-access-rights record-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-type) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len operation-type) u33) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> verification-code u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_VERIFICATION_FAILED)

    (map-set access-control-storage
      { record-id: record-id, authorized-principal: tx-sender }
      (merge access-info { authorization-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Verification helper for tag validity
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Verification helper for tag collection
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Verification helper for principal validity
(define-private (validate-principal (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Query helper for record presence
(define-private (record-exists (record-id uint))
  (is-some (map-get? registry-storage { record-id: record-id }))
)

;; Query helper for ownership verification
(define-private (verify-ownership (record-id uint) (addr principal))
  (match (map-get? registry-storage { record-id: record-id })
    record-info (is-eq (get record-owner record-info) addr)
    false
  )
)

;; Query helper for numeric value retrieval
(define-private (retrieve-numeric-value (record-id uint))
  (default-to u0 
    (get numeric-value 
      (map-get? registry-storage { record-id: record-id })
    )
  )
)

;; Query helper for access verification
(define-private (verify-access-rights (record-id uint) (addr principal))
  (match (map-get? access-control-storage { record-id: record-id, authorized-principal: addr })
    access-info (get has-access access-info)
    false
  )
)

;; Query helper for bookmark status
(define-private (check-bookmark-status (record-id uint) (addr principal))
  (is-some (map-get? bookmark-storage { bookmark-owner: addr, record-id: record-id }))
)

;; Public interface for record creation
(define-public (create-registry-record (name (string-ascii 64)) (value uint) (marker (string-ascii 32)) 
                                  (details (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len name) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len name) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> value u0) ERR_NUMERIC_VALIDATION_FAILED)
    (asserts! (< value u1000000000) ERR_NUMERIC_VALIDATION_FAILED)
    (asserts! (> (len marker) u0) ERR_PARAMETER_INVALID)
    (asserts! (< (len marker) u33) ERR_PARAMETER_INVALID)
    (asserts! (> (len details) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len details) u129) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection tags) ERR_STRING_VALIDATION_FAILED)

    (map-insert registry-storage
      { record-id: next-record-id }
      {
        record-name: name,
        record-owner: tx-sender,
        numeric-value: value,
        block-created: block-height,
        geographic-marker: marker,
        detail-text: details,
        tag-collection: tags
      }
    )

    (map-insert access-control-storage
      { record-id: next-record-id, authorized-principal: tx-sender }
      { 
        has-access: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (var-set record-sequence next-record-id)
    (ok next-record-id)
  )
)

;; Public interface for record modification
(define-public (modify-registry-record (record-id uint) (updated-name (string-ascii 64)) (updated-value uint) 
                                  (updated-marker (string-ascii 32)) (updated-details (string-ascii 128)) 
                                  (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-info) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len updated-name) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len updated-name) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> updated-value u0) ERR_NUMERIC_VALIDATION_FAILED)
    (asserts! (< updated-value u1000000000) ERR_NUMERIC_VALIDATION_FAILED)
    (asserts! (> (len updated-marker) u0) ERR_PARAMETER_INVALID)
    (asserts! (< (len updated-marker) u33) ERR_PARAMETER_INVALID)
    (asserts! (> (len updated-details) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len updated-details) u129) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection updated-tags) ERR_STRING_VALIDATION_FAILED)

    (map-set registry-storage
      { record-id: record-id }
      (merge record-info { 
        record-name: updated-name, 
        numeric-value: updated-value, 
        geographic-marker: updated-marker, 
        detail-text: updated-details, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

;; Public interface for record removal
(define-public (remove-registry-record (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-info) tx-sender) ERR_ACCESS_DENIED)

    (map-delete registry-storage { record-id: record-id })
    (ok true)
  )
)

;; Public interface for activity logging
(define-public (record-activity-log (record-id uint) (activity-category (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-access-rights record-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len activity-category) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len activity-category) u33) ERR_STRING_VALIDATION_FAILED)
    (asserts! (> (len activity-details) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len activity-details) u97) ERR_STRING_VALIDATION_FAILED)

    (map-set access-control-storage
      { record-id: record-id, authorized-principal: tx-sender }
      { 
        has-access: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Public interface for data integrity validation
(define-public (verify-record-integrity (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owner-access (map-get? access-control-storage { record-id: record-id, authorized-principal: (get record-owner record-info) }))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership record-id tx-sender) ERR_ACCESS_DENIED)

    (asserts! (is-some owner-access) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get record-name record-info)) u0) (< (len (get record-name record-info)) u65)) ERR_STRING_VALIDATION_FAILED)
    (asserts! (and (> (get numeric-value record-info) u0) (< (get numeric-value record-info) u1000000000)) ERR_NUMERIC_VALIDATION_FAILED)
    (asserts! (and (> (len (get geographic-marker record-info)) u0) (< (len (get geographic-marker record-info)) u33)) ERR_PARAMETER_INVALID)
    (asserts! (and (> (len (get detail-text record-info)) u0) (< (len (get detail-text record-info)) u129)) ERR_STRING_VALIDATION_FAILED)
    (asserts! (validate-tag-collection (get tag-collection record-info)) ERR_STRING_VALIDATION_FAILED)

    (ok true)
  )
)

;; Administrative override for ownership transfer
(define-public (execute-admin-transfer (record-id uint) (recipient-principal principal) (justification (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_INITIALIZER) ERR_ACCESS_DENIED)
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (validate-principal recipient-principal) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_STRING_VALIDATION_FAILED)
    (asserts! (< (len justification) u65) ERR_STRING_VALIDATION_FAILED)
    (asserts! (not (is-eq recipient-principal (get record-owner record-info))) ERR_VERIFICATION_FAILED)

    (map-set registry-storage
      { record-id: record-id }
      (merge record-info { record-owner: recipient-principal })
    )

    (map-set access-control-storage
      { record-id: record-id, authorized-principal: recipient-principal }
      {
        has-access: true,
        authorized-by: PROTOCOL_INITIALIZER,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public interface for permission reset
(define-public (reinitialize-permissions (record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? registry-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-ownership record-id tx-sender) ERR_ACCESS_DENIED)

    (map-set access-control-storage
      { record-id: record-id, authorized-principal: tx-sender }
      { 
        has-access: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

