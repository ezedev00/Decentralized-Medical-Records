;; Decentralized Medical Records Contract
;; Patient-controlled health data with provider access permissions

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-unauthorized (err u100))
(define-constant err-not-found (err u101))
(define-constant err-invalid-input (err u102))
(define-constant err-access-denied (err u103))
(define-constant err-already-exists (err u104))
(define-constant err-expired-access (err u105))

;; Data Variables
(define-data-var next-record-id uint u1)
(define-data-var next-provider-id uint u1)

;; Data Maps

;; Patient registration
(define-map patients
  { patient-address: principal }
  { 
    registered: bool,
    public-key: (string-ascii 66),
    emergency-contact: (optional principal),
    created-at: uint
  }
)

;; Healthcare provider registration
(define-map providers
  { provider-id: uint }
  {
    provider-address: principal,
    name: (string-ascii 100),
    license-number: (string-ascii 50),
    specialty: (string-ascii 50),
    verified: bool,
    created-at: uint
  }
)

;; Provider address to ID mapping
(define-map provider-address-to-id
  { provider-address: principal }
  { provider-id: uint }
)

;; Medical records
(define-map medical-records
  { record-id: uint }
  {
    patient: principal,
    record-hash: (string-ascii 64),
    record-type: (string-ascii 30),
    created-by: uint,
    created-at: uint,
    updated-at: uint,
    is-emergency: bool
  }
)

;; Patient's record ownership
(define-map patient-records
  { patient: principal, record-id: uint }
  { exists: bool }
)

;; Access permissions
(define-map access-permissions
  { patient: principal, provider-id: uint }
  {
    granted: bool,
    access-level: (string-ascii 20),
    granted-at: uint,
    expires-at: (optional uint),
    specific-records: (list 20 uint)
  }
)

;; Emergency access
(define-map emergency-access
  { patient: principal }
  {
    enabled: bool,
    emergency-contacts: (list 5 principal),
    providers-with-access: (list 10 uint)
  }
)

;; Audit trail
(define-map access-logs
  { log-id: uint }
  {
    patient: principal,
    provider-id: uint,
    record-id: uint,
    access-type: (string-ascii 20),
    timestamp: uint
  }
)

(define-data-var next-log-id uint u1)

;; Private Functions

;; Check if caller is registered patient
(define-private (is-registered-patient (patient principal))
  (default-to false (get registered (map-get? patients { patient-address: patient })))
)

;; Check if provider exists and is verified
(define-private (is-verified-provider (provider-id uint))
  (match (map-get? providers { provider-id: provider-id })
    provider (get verified provider)
    false
  )
)

;; Log access attempt
(define-private (log-access (patient principal) (provider-id uint) (record-id uint) (access-type (string-ascii 20)))
  (let ((log-id (var-get next-log-id)))
    (map-set access-logs
      { log-id: log-id }
      {
        patient: patient,
        provider-id: provider-id,
        record-id: record-id,
        access-type: access-type,
        timestamp: block-height
      }
    )
    (var-set next-log-id (+ log-id u1))
    (ok log-id)
  )
)

;; Public Functions

;; Patient Registration
(define-public (register-patient (public-key (string-ascii 66)) (emergency-contact (optional principal)))
  (begin
    (asserts! (is-none (map-get? patients { patient-address: tx-sender })) err-already-exists)
    (map-set patients
      { patient-address: tx-sender }
      {
        registered: true,
        public-key: public-key,
        emergency-contact: emergency-contact,
        created-at: block-height
      }
    )
    (ok true)
  )
)

;; Provider Registration (only contract owner can register providers)
(define-public (register-provider 
  (provider-address principal)
  (name (string-ascii 100))
  (license-number (string-ascii 50))
  (specialty (string-ascii 50)))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
    (let ((provider-id (var-get next-provider-id)))
      (map-set providers
        { provider-id: provider-id }
        {
          provider-address: provider-address,
          name: name,
          license-number: license-number,
          specialty: specialty,
          verified: true,
          created-at: block-height
        }
      )
      (map-set provider-address-to-id
        { provider-address: provider-address }
        { provider-id: provider-id }
      )
      (var-set next-provider-id (+ provider-id u1))
      (ok provider-id)
    )
  )
)

;; Create Medical Record
(define-public (create-medical-record 
  (patient principal)
  (record-hash (string-ascii 64))
  (record-type (string-ascii 30))
  (is-emergency bool))
  (let (
    (provider-info (map-get? provider-address-to-id { provider-address: tx-sender }))
    (record-id (var-get next-record-id))
  )
    (asserts! (is-some provider-info) err-unauthorized)
    (asserts! (is-registered-patient patient) err-not-found)
    (let ((provider-id (get provider-id (unwrap! provider-info err-unauthorized))))
      (asserts! (is-verified-provider provider-id) err-unauthorized)
      
      (map-set medical-records
        { record-id: record-id }
        {
          patient: patient,
          record-hash: record-hash,
          record-type: record-type,
          created-by: provider-id,
          created-at: block-height,
          updated-at: block-height,
          is-emergency: is-emergency
        }
      )
      
      (map-set patient-records
        { patient: patient, record-id: record-id }
        { exists: true }
      )
      
      (var-set next-record-id (+ record-id u1))
      (unwrap! (log-access patient provider-id record-id "create") err-unauthorized)
      (ok record-id)
    )
  )
)

;; Grant Access Permission
(define-public (grant-access-permission 
  (provider-id uint)
  (access-level (string-ascii 20))
  (expires-at (optional uint))
  (specific-records (list 20 uint)))
  (begin
    (asserts! (is-registered-patient tx-sender) err-unauthorized)
    (asserts! (is-verified-provider provider-id) err-not-found)
    
    (map-set access-permissions
      { patient: tx-sender, provider-id: provider-id }
      {
        granted: true,
        access-level: access-level,
        granted-at: block-height,
        expires-at: expires-at,
        specific-records: specific-records
      }
    )
    (ok true)
  )
)

;; Revoke Access Permission
(define-public (revoke-access-permission (provider-id uint))
  (begin
    (asserts! (is-registered-patient tx-sender) err-unauthorized)
    (map-delete access-permissions { patient: tx-sender, provider-id: provider-id })
    (ok true)
  )
)

;; Access Medical Record
(define-public (access-medical-record (patient principal) (record-id uint))
  (let (
    (provider-info (map-get? provider-address-to-id { provider-address: tx-sender }))
    (record (map-get? medical-records { record-id: record-id }))
  )
    (asserts! (is-some provider-info) err-unauthorized)
    (asserts! (is-some record) err-not-found)
    
    (let (
      (provider-id (get provider-id (unwrap! provider-info err-unauthorized)))
      (record-data (unwrap! record err-not-found))
    )
      (asserts! (is-eq (get patient record-data) patient) err-invalid-input)
      
      ;; Check access permissions
      (let ((permission (map-get? access-permissions { patient: patient, provider-id: provider-id })))
        (asserts! (is-some permission) err-access-denied)
        (let ((perm-data (unwrap! permission err-access-denied)))
          (asserts! (get granted perm-data) err-access-denied)
          
          ;; Check expiration
          (match (get expires-at perm-data)
            exp-time (asserts! (< block-height exp-time) err-expired-access)
            true
          )
          
          ;; Check specific record access
          (if (> (len (get specific-records perm-data)) u0)
            (asserts! (is-some (index-of (get specific-records perm-data) record-id)) err-access-denied)
            true
          )
          
          (unwrap! (log-access patient provider-id record-id "access") err-unauthorized)
          (ok record-data)
        )
      )
    )
  )
)

;; Emergency Access Setup
(define-public (setup-emergency-access 
  (enabled bool)
  (emergency-contacts (list 5 principal))
  (providers-with-access (list 10 uint)))
  (begin
    (asserts! (is-registered-patient tx-sender) err-unauthorized)
    (map-set emergency-access
      { patient: tx-sender }
      {
        enabled: enabled,
        emergency-contacts: emergency-contacts,
        providers-with-access: providers-with-access
      }
    )
    (ok true)
  )
)

;; Emergency Record Access
(define-public (emergency-access-record (patient principal) (record-id uint))
  (let (
    (provider-info (map-get? provider-address-to-id { provider-address: tx-sender }))
    (emergency-config (map-get? emergency-access { patient: patient }))
    (record (map-get? medical-records { record-id: record-id }))
  )
    (asserts! (is-some provider-info) err-unauthorized)
    (asserts! (is-some emergency-config) err-access-denied)
    (asserts! (is-some record) err-not-found)
    
    (let (
      (provider-id (get provider-id (unwrap! provider-info err-unauthorized)))
      (emergency-data (unwrap! emergency-config err-access-denied))
      (record-data (unwrap! record err-not-found))
    )
      (asserts! (get enabled emergency-data) err-access-denied)
      (asserts! (get is-emergency record-data) err-access-denied)
      (asserts! (is-some (index-of (get providers-with-access emergency-data) provider-id)) err-access-denied)
      
      (unwrap! (log-access patient provider-id record-id "emergency") err-unauthorized)
      (ok record-data)
    )
  )
)

;; Read-only Functions

;; Get Patient Info
(define-read-only (get-patient-info (patient principal))
  (map-get? patients { patient-address: patient })
)

;; Get Provider Info
(define-read-only (get-provider-info (provider-id uint))
  (map-get? providers { provider-id: provider-id })
)

;; Get Provider ID by Address
(define-read-only (get-provider-id (provider-address principal))
  (map-get? provider-address-to-id { provider-address: provider-address })
)

;; Get Access Permission
(define-read-only (get-access-permission (patient principal) (provider-id uint))
  (map-get? access-permissions { patient: patient, provider-id: provider-id })
)

;; Get Patient Records Count
(define-read-only (get-patient-record-exists (patient principal) (record-id uint))
  (map-get? patient-records { patient: patient, record-id: record-id })
)

;; Get Emergency Access Config
(define-read-only (get-emergency-access-config (patient principal))
  (map-get? emergency-access { patient: patient })
)

;; Get Access Log
(define-read-only (get-access-log (log-id uint))
  (map-get? access-logs { log-id: log-id })
)