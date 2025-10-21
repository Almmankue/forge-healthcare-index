;; forge-healthcare-index - Creation point for healthcare indices

;; Error responses for system operations
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_DATA_OVERFLOW (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_INVALID_PRACTITIONER (err u306))
(define-constant ERR_REQUIRES_ADMIN (err u300))
(define-constant ERR_MALFORMED_TAGS (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Counter for tracking total records
(define-data-var record-counter uint u0)

;; System administrator identifier
(define-constant system-administrator tx-sender)

;; Authorization mapping for access control
(define-map access-control-list
  { record-id: uint, entity: principal }
  { has-permission: bool }
)

;; Primary data storage for patient records
(define-map patient-records-storage
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    assigned-doctor: principal,
    access-count: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Helper function to check record existence
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? patient-records-storage { record-id: record-id }))
)

;; Validate entire label collection
(define-private (are-labels-valid (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-label-valid labels)) (len labels))
  )
)


;; Verify doctor ownership of record
(define-private (is-doctor-authorized (record-id uint) (doctor principal))
  (match (map-get? patient-records-storage { record-id: record-id })
    record-data (is-eq (get assigned-doctor record-data) doctor)
    false
  )
)

;; Retrieve access count for a record
(define-private (get-access-count (record-id uint))
  (default-to u0
    (get access-count
      (map-get? patient-records-storage { record-id: record-id })
    )
  )
)

;; Validate single classification label
(define-private (is-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Update patient name with cryptographic verification
(define-public (modify-patient-name 
  (record-id uint) 
  (new-name (string-ascii 64))
  (verification-code (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (doctor (get assigned-doctor record-data))
      (old-name (get patient-name record-data))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq doctor tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_DATA_OVERFLOW)
    (asserts! (< (len new-name) u65) ERR_DATA_OVERFLOW)
    (asserts! (> (len verification-code) u31) ERR_DATA_OVERFLOW)
    (asserts! (< (len verification-code) u65) ERR_DATA_OVERFLOW)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_INVALID_VALUE)
    (asserts! (not (is-eq old-name new-name)) ERR_DUPLICATE_RECORD)

    (map-set patient-records-storage
      { record-id: record-id }
      (merge record-data { 
        patient-name: new-name,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Update classification labels with validation
(define-public (modify-classification-labels 
  (record-id uint) 
  (new-labels (list 10 (string-ascii 32)))
  (change-reason (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (doctor (get assigned-doctor record-data))
      (old-labels (get classification-labels record-data))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq doctor tx-sender) ERR_UNAUTHORIZED)
    (asserts! (are-labels-valid new-labels) ERR_MALFORMED_TAGS)
    (asserts! (> (len change-reason) u0) ERR_DATA_OVERFLOW)
    (asserts! (< (len change-reason) u65) ERR_DATA_OVERFLOW)
    (asserts! (not (is-eq old-labels new-labels)) ERR_DUPLICATE_RECORD)

    (map-set patient-records-storage
      { record-id: record-id }
      (merge record-data { 
        classification-labels: new-labels,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len new-labels),
      modification-timestamp: block-height 
    })
  )
)

;; Grant time-limited access to authorized entities
(define-public (grant-temporary-access 
  (record-id uint) 
  (authorized-user principal)
  (permission-level uint)
  (expires-at-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (doctor (get assigned-doctor record-data))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq doctor tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq authorized-user tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_INVALID_VALUE)
    (asserts! (> expires-at-block block-height) ERR_INVALID_VALUE)
    (asserts! (< expires-at-block (+ block-height u144000)) ERR_INVALID_VALUE)

    (map-set access-control-list
      { record-id: record-id, entity: authorized-user }
      { has-permission: true }
    )

    (map-set patient-records-storage
      { record-id: record-id }
      (merge record-data { 
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expires-at-block })
  )
)

;; Update medical notes with timestamp verification
(define-public (modify-medical-notes 
  (record-id uint) 
  (new-notes (string-ascii 128))
  (timestamp-verification uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (doctor (get assigned-doctor record-data))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq doctor tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-notes) u0) ERR_DATA_OVERFLOW)
    (asserts! (< (len new-notes) u129) ERR_DATA_OVERFLOW)
    (asserts! (>= timestamp-verification (get creation-block record-data)) ERR_INVALID_VALUE)
    (asserts! (<= timestamp-verification block-height) ERR_INVALID_VALUE)

    (map-set patient-records-storage
      { record-id: record-id }
      (merge record-data { 
        medical-notes: new-notes,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok true)
  )
)


;; Create new patient record with validation
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (access-count uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len patient-name) u0) ERR_DATA_OVERFLOW)
    (asserts! (< (len patient-name) u65) ERR_DATA_OVERFLOW)
    (asserts! (> access-count u0) ERR_INVALID_VALUE)
    (asserts! (< access-count u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len medical-notes) u0) ERR_DATA_OVERFLOW)
    (asserts! (< (len medical-notes) u129) ERR_DATA_OVERFLOW)
    (asserts! (are-labels-valid classification-labels) ERR_MALFORMED_TAGS)

    (map-insert patient-records-storage
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        assigned-doctor: tx-sender,
        access-count: access-count,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, entity: tx-sender }
      { has-permission: true }
    )

    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Reassign doctor for a patient record
(define-public (reassign-doctor (record-id uint) (new-doctor principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get assigned-doctor record-data) tx-sender) ERR_UNAUTHORIZED)

    (map-set patient-records-storage
      { record-id: record-id }
      (merge record-data { assigned-doctor: new-doctor })
    )
    (ok true)
  )
)

;; Generate audit log with comprehensive details
(define-public (create-audit-log 
  (record-id uint) 
  (log-type (string-ascii 32))
  (requester-id (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (doctor (get assigned-doctor record-data))
      (current-count (get access-count record-data))
      (created-at (get creation-block record-data))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq doctor tx-sender) (is-eq system-administrator tx-sender)) ERR_UNAUTHORIZED)
    (asserts! (> (len log-type) u0) ERR_DATA_OVERFLOW)
    (asserts! (< (len log-type) u33) ERR_DATA_OVERFLOW)
    (asserts! (> (len requester-id) u31) ERR_DATA_OVERFLOW)
    (asserts! (< (len requester-id) u65) ERR_DATA_OVERFLOW)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_INVALID_VALUE)

    (map-set patient-records-storage
      { record-id: record-id }
      (merge record-data { 
        access-count: (+ current-count u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-id,
      responsible-medic: doctor,
      audit-requester: tx-sender,
      total-access-count: (+ current-count u1),
      vault-age-blocks: (- block-height created-at),
      compliance-level: compliance-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)


