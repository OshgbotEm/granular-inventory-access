
;; granular-authorization-repository
;; ========================================
;; DATA STRUCTURE DEFINITIONS
;; ========================================

;; Tracks which inventory items principals are monitoring
(define-map observer-catalog
  { observer-address: principal, observed-item: uint }
  {
    catalog-inception: uint,
    catalog-modification: uint
  }
)

;; Controls which principals can view specific inventory records
(define-map access-control-ledger
  { item-identifier: uint, requesting-address: principal }
  { 
    access-granted: bool,
    grantor-address: principal,
    grant-block: uint
  }
)

;; Primary storage for complete inventory item records
(define-map inventory-vault
  { item-identifier: uint }
  {
    item-label: (string-ascii 64),
    owner-address: principal,
    quantity-amount: uint,
    registration-block: uint,
    location-code: (string-ascii 32),
    description-field: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; CONSTANT ERROR DEFINITIONS
;; ========================================
(define-constant ERROR_ITEM_NOT_FOUND (err u301))
(define-constant ERROR_ITEM_DUPLICATE (err u302))
(define-constant ERROR_STRING_FORMAT (err u303))
(define-constant ERROR_VALUE_RANGE (err u304))
(define-constant ERROR_NOT_AUTHORIZED (err u305))
(define-constant ERROR_LOCATION_FORMAT (err u306))
(define-constant ERROR_FORBIDDEN_ACTION (err u307))
(define-constant ERROR_ACCESS_RESTRICTED (err u308))
(define-constant ERROR_VERIFICATION_FAIL (err u309))
(define-constant ERROR_ADDRESS_INVALID (err u310))
(define-constant ERROR_OBSERVER_EXISTS (err u311))
(define-constant ERROR_OBSERVER_MISSING (err u312))

;; ========================================
;; ADMIN AUTHORITY DEFINITION
;; ========================================
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; ========================================
;; INVENTORY COUNTER VARIABLE
;; ========================================
(define-data-var registered-items-count uint u0)


;; ========================================
;; ITEM MODIFICATION FUNCTIONS
;; ========================================

;; Modifies existing inventory item details with authorization
(define-public (modify-item-details (item-identifier uint) (new-label (string-ascii 64)) (new-quantity uint) 
                                      (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                      (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get owner-address inventory-record) tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (> (len new-label) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len new-label) u65) ERROR_STRING_FORMAT)
    (asserts! (> (len new-description) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len new-description) u129) ERROR_STRING_FORMAT)
    (asserts! (> new-quantity u0) ERROR_VALUE_RANGE)
    (asserts! (< new-quantity u1000000000) ERROR_VALUE_RANGE)
    (asserts! (> (len new-location) u0) ERROR_LOCATION_FORMAT)
    (asserts! (< (len new-location) u33) ERROR_LOCATION_FORMAT)
    (asserts! (validate-tag-list new-tags) ERROR_STRING_FORMAT)

    (map-set inventory-vault
      { item-identifier: item-identifier }
      (merge inventory-record { 
        item-label: new-label, 
        quantity-amount: new-quantity, 
        location-code: new-location, 
        description-field: new-description, 
        tag-collection: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION FUNCTIONS
;; ========================================

;; Performs multi-stage verification for secure operations
(define-public (process-security-verification (item-identifier uint) (verification-code uint) (action-type (string-ascii 32)))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-ledger { item-identifier: item-identifier, requesting-address: tx-sender }) ERROR_ACCESS_RESTRICTED))
      (hash-result (+ item-identifier block-height (get quantity-amount inventory-record)))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (authorized-viewer item-identifier tx-sender) ERROR_ACCESS_RESTRICTED)
    (asserts! (> (len action-type) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len action-type) u33) ERROR_STRING_FORMAT)
    (asserts! (> verification-code u0) ERROR_VERIFICATION_FAIL)
    (asserts! (is-eq (mod hash-result u1000) (mod verification-code u1000)) ERROR_VERIFICATION_FAIL)

    (map-set access-control-ledger
      { item-identifier: item-identifier, requesting-address: tx-sender }
      (merge access-record { grant-block: block-height })
    )

    (ok hash-result)
  )
)

;; ========================================
;; ACTIVITY LOGGING FUNCTIONS
;; ========================================

;; Records activity log for audit purposes
(define-public (record-activity-log (item-identifier uint) (activity-type (string-ascii 32)) (activity-notes (string-ascii 96)))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (authorized-viewer item-identifier tx-sender) ERROR_ACCESS_RESTRICTED)
    (asserts! (> (len activity-type) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len activity-type) u33) ERROR_STRING_FORMAT)
    (asserts! (> (len activity-notes) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len activity-notes) u97) ERROR_STRING_FORMAT)

    (map-set access-control-ledger
      { item-identifier: item-identifier, requesting-address: tx-sender }
      { 
        access-granted: true,
        grantor-address: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; VALIDATION HELPER FUNCTIONS
;; ========================================

;; Validates individual tag meets length requirements
(define-private (validate-single-tag (tag-string (string-ascii 32)))
  (and 
    (> (len tag-string) u0)
    (< (len tag-string) u33)
  )
)

;; Validates complete tag list structure and contents
(define-private (validate-tag-list (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter validate-single-tag tag-array)) (len tag-array))
  )
)

;; Checks if inventory item exists in vault
(define-private (item-registered (item-identifier uint))
  (is-some (map-get? inventory-vault { item-identifier: item-identifier }))
)

;; Verifies principal is owner of specified item
(define-private (verify-ownership (item-identifier uint) (address-to-verify principal))
  (match (map-get? inventory-vault { item-identifier: item-identifier })
    inventory-record (is-eq (get owner-address inventory-record) address-to-verify)
    false
  )
)

;; Ensures principal is not zero address
(define-private (validate-address (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

;; Checks if principal has viewing rights
(define-private (authorized-viewer (item-identifier uint) (requesting-address principal))
  (match (map-get? access-control-ledger { item-identifier: item-identifier, requesting-address: requesting-address })
    access-record (get access-granted access-record)
    false
  )
)

;; Verifies item is in observation list
(define-private (is-observed (item-identifier uint) (observer-address principal))
  (is-some (map-get? observer-catalog { observer-address: observer-address, observed-item: item-identifier }))
)

;; ========================================
;; READ-ONLY QUERY INTERFACES
;; ========================================

;; Retrieves access status for specific item and principal
(define-read-only (retrieve-access-status (item-identifier uint) (requesting-address principal))
  (ok (authorized-viewer item-identifier requesting-address))
)

;; ========================================
;; ITEM REGISTRATION FUNCTION
;; ========================================

;; Registers new inventory item with comprehensive validation
(define-public (register-inventory-item (label (string-ascii 64)) (quantity uint) (location (string-ascii 32)) 
                                   (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-item-id (+ (var-get registered-items-count) u1))
    )
    (asserts! (> (len label) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len label) u65) ERROR_STRING_FORMAT)
    (asserts! (> (len description) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len description) u129) ERROR_STRING_FORMAT)
    (asserts! (> quantity u0) ERROR_VALUE_RANGE)
    (asserts! (< quantity u1000000000) ERROR_VALUE_RANGE)
    (asserts! (> (len location) u0) ERROR_LOCATION_FORMAT)
    (asserts! (< (len location) u33) ERROR_LOCATION_FORMAT)
    (asserts! (validate-tag-list tags) ERROR_STRING_FORMAT)

    (map-insert inventory-vault
      { item-identifier: next-item-id }
      {
        item-label: label,
        owner-address: tx-sender,
        quantity-amount: quantity,
        registration-block: block-height,
        location-code: location,
        description-field: description,
        tag-collection: tags
      }
    )

    (map-insert access-control-ledger
      { item-identifier: next-item-id, requesting-address: tx-sender }
      { 
        access-granted: true,
        grantor-address: tx-sender,
        grant-block: block-height
      }
    )

    (var-set registered-items-count next-item-id)
    (ok next-item-id)
  )
)

;; ========================================
;; DATA INTEGRITY FUNCTIONS
;; ========================================

;; Validates data integrity across all item fields
(define-public (validate-data-integrity (item-identifier uint))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
      (owner-access (map-get? access-control-ledger { item-identifier: item-identifier, requesting-address: (get owner-address inventory-record) }))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (is-some owner-access) ERROR_ACCESS_RESTRICTED)
    (asserts! (and (> (len (get item-label inventory-record)) u0) (< (len (get item-label inventory-record)) u65)) ERROR_STRING_FORMAT)
    (asserts! (and (> (get quantity-amount inventory-record) u0) (< (get quantity-amount inventory-record) u1000000000)) ERROR_VALUE_RANGE)
    (asserts! (and (> (len (get location-code inventory-record)) u0) (< (len (get location-code inventory-record)) u33)) ERROR_LOCATION_FORMAT)
    (asserts! (and (> (len (get description-field inventory-record)) u0) (< (len (get description-field inventory-record)) u129)) ERROR_STRING_FORMAT)
    (asserts! (validate-tag-list (get tag-collection inventory-record)) ERROR_STRING_FORMAT)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE FUNCTIONS
;; ========================================

;; Executes administrative transfer with justification
(define-public (admin-force-transfer (item-identifier uint) (new-owner-address principal) (reason-text (string-ascii 64)))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERROR_NOT_AUTHORIZED)
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (validate-address new-owner-address) ERROR_ADDRESS_INVALID)
    (asserts! (> (len reason-text) u0) ERROR_STRING_FORMAT)
    (asserts! (< (len reason-text) u65) ERROR_STRING_FORMAT)
    (asserts! (not (is-eq new-owner-address (get owner-address inventory-record))) ERROR_VERIFICATION_FAIL)

    (map-set inventory-vault
      { item-identifier: item-identifier }
      (merge inventory-record { owner-address: new-owner-address })
    )

    (map-set access-control-ledger
      { item-identifier: item-identifier, requesting-address: new-owner-address }
      {
        access-granted: true,
        grantor-address: SYSTEM_ADMINISTRATOR,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS CONTROL FUNCTIONS
;; ========================================

;; Grants viewing access to specified principal
(define-public (grant-viewing-access (item-identifier uint) (requesting-address principal))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requesting-address tx-sender)) ERROR_VERIFICATION_FAIL)

    (map-set access-control-ledger
      { item-identifier: item-identifier, requesting-address: requesting-address }
      { 
        access-granted: true,
        grantor-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Revokes viewing access from specified principal
(define-public (revoke-viewing-access (item-identifier uint) (requesting-address principal))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-ledger { item-identifier: item-identifier, requesting-address: requesting-address }) ERROR_NOT_AUTHORIZED))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requesting-address tx-sender)) ERROR_VERIFICATION_FAIL)

    (map-delete access-control-ledger { item-identifier: item-identifier, requesting-address: requesting-address })

    (if (is-observed item-identifier requesting-address)
      (map-delete observer-catalog { observer-address: requesting-address, observed-item: item-identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER FUNCTIONS
;; ========================================

;; Transfers item ownership to new principal
(define-public (transfer-item-ownership (item-identifier uint) (new-owner-address principal))
  (let
    (
      (inventory-record (unwrap! (map-get? inventory-vault { item-identifier: item-identifier }) ERROR_ITEM_NOT_FOUND))
    )
    (asserts! (item-registered item-identifier) ERROR_ITEM_NOT_FOUND)
    (asserts! (verify-ownership item-identifier tx-sender) ERROR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner-address tx-sender)) ERROR_VERIFICATION_FAIL)
    (asserts! (validate-address new-owner-address) ERROR_ADDRESS_INVALID)

    (map-set inventory-vault
      { item-identifier: item-identifier }
      (merge inventory-record { owner-address: new-owner-address })
    )

    (map-set access-control-ledger
      { item-identifier: item-identifier, requesting-address: new-owner-address }
      {
        access-granted: true,
        grantor-address: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

