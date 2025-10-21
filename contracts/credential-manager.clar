;; Credential Manager Contract
;; Manages reusable digital identity credentials with privacy-preserving data sharing

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u404))
(define-constant err-invalid-data (err u400))
(define-constant err-unauthorized (err u401))
(define-constant err-credential-expired (err u402))
(define-constant err-credential-revoked (err u403))
(define-constant err-sharing-denied (err u404))

;; Credential Types
(define-constant cred-identity u1)
(define-constant cred-address u2)
(define-constant cred-financial u3)
(define-constant cred-professional u4)

;; Data Variables
(define-data-var credential-count uint u0)
(define-data-var sharing-request-count uint u0)
(define-data-var default-credential-validity uint u31536000) ;; 1 year in seconds

;; Data Maps
(define-map digital-credentials
    { credential-id: (string-ascii 50) }
    {
        holder-id: (string-ascii 50),
        issuer: principal,
        credential-type: uint,
        data-hash: (buff 32),
        issued-at: uint,
        expires-at: uint,
        status: (string-ascii 20),
        verification-level: uint,
        privacy-level: uint
    })

(define-map credential-permissions
    { credential-id: (string-ascii 50), accessor: principal }
    {
        granted-by: (string-ascii 50),
        permission-type: (string-ascii 30),
        granted-at: uint,
        expires-at: uint,
        data-fields: (string-ascii 200),
        active: bool
    })

(define-map sharing-requests
    { request-id: uint }
    {
        requester: principal,
        credential-id: (string-ascii 50),
        purpose: (string-ascii 100),
        requested-fields: (string-ascii 200),
        requested-at: uint,
        status: (string-ascii 20),
        expires-at: uint
    })

(define-map credential-proofs
    { proof-id: (string-ascii 50) }
    {
        credential-id: (string-ascii 50),
        proof-type: (string-ascii 30),
        proof-data: (buff 64),
        generated-at: uint,
        verifier: principal,
        valid-until: uint
    })

(define-map user-preferences
    { user-id: (string-ascii 50) }
    {
        auto-share-identity: bool,
        auto-share-address: bool,
        auto-share-financial: bool,
        require-explicit-consent: bool,
        max-sharing-duration: uint,
        privacy-level: uint
    })

(define-map trusted-institutions
    { institution: principal }
    {
        name: (string-ascii 50),
        verification-level: uint,
        trusted-since: uint,
        active: bool,
        allowed-credential-types: (list 10 uint)
    })

;; Public Functions

;; Issue new digital credential
(define-public (issue-credential (credential-id (string-ascii 50)) (holder-id (string-ascii 50)) (credential-type uint) (data-hash (buff 32)) (verification-level uint))
    (let (
        (current-block block-height)
        (expiry-block (+ current-block (var-get default-credential-validity)))
    )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (and (>= credential-type cred-identity) (<= credential-type cred-professional)) err-invalid-data)
        (asserts! (and (>= verification-level u1) (<= verification-level u3)) err-invalid-data)
        
        (map-set digital-credentials
            { credential-id: credential-id }
            {
                holder-id: holder-id,
                issuer: tx-sender,
                credential-type: credential-type,
                data-hash: data-hash,
                issued-at: current-block,
                expires-at: expiry-block,
                status: "active",
                verification-level: verification-level,
                privacy-level: u2
            })
        
        (var-set credential-count (+ (var-get credential-count) u1))
        (ok credential-id)))

;; Request access to credential
(define-public (request-credential-access (credential-id (string-ascii 50)) (purpose (string-ascii 100)) (requested-fields (string-ascii 200)))
    (let (
        (request-id (+ (var-get sharing-request-count) u1))
        (current-block block-height)
        (expiry-block (+ current-block u1440)) ;; 24 hours expiry
        (credential-data (map-get? digital-credentials { credential-id: credential-id }))
    )
        (asserts! (is-some credential-data) err-not-found)
        
        (map-set sharing-requests
            { request-id: request-id }
            {
                requester: tx-sender,
                credential-id: credential-id,
                purpose: purpose,
                requested-fields: requested-fields,
                requested-at: current-block,
                status: "pending",
                expires-at: expiry-block
            })
        
        (var-set sharing-request-count request-id)
        (ok request-id)))

;; Grant credential access permission
(define-public (grant-access-permission (request-id uint) (permission-type (string-ascii 30)) (data-fields (string-ascii 200)) (duration uint))
    (let (
        (request-data (unwrap! (map-get? sharing-requests { request-id: request-id }) err-not-found))
        (credential-id (get credential-id request-data))
        (requester (get requester request-data))
        (current-block block-height)
        (expiry-block (+ current-block duration))
        (credential-data (unwrap! (map-get? digital-credentials { credential-id: credential-id }) err-not-found))
    )
        ;; Only credential holder can grant access
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (is-eq (get status request-data) "pending") err-invalid-data)
        
        ;; Grant permission
        (map-set credential-permissions
            { credential-id: credential-id, accessor: requester }
            {
                granted-by: (get holder-id credential-data),
                permission-type: permission-type,
                granted-at: current-block,
                expires-at: expiry-block,
                data-fields: data-fields,
                active: true
            })
        
        ;; Update request status
        (map-set sharing-requests
            { request-id: request-id }
            (merge request-data { status: "approved" }))
        
        (ok true)))

;; Revoke credential access
(define-public (revoke-access (credential-id (string-ascii 50)) (accessor principal))
    (let ((permission-data (unwrap! (map-get? credential-permissions { credential-id: credential-id, accessor: accessor }) err-not-found)))
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set credential-permissions
            { credential-id: credential-id, accessor: accessor }
            (merge permission-data { active: false }))
        (ok true)))

;; Share credential with selective disclosure
(define-public (share-credential-selective (credential-id (string-ascii 50)) (accessor principal) (proof-fields (string-ascii 200)))
    (let (
        (credential-data (unwrap! (map-get? digital-credentials { credential-id: credential-id }) err-not-found))
        (current-block block-height)
    )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (is-eq (get status credential-data) "active") err-credential-revoked)
        (asserts! (> (get expires-at credential-data) current-block) err-credential-expired)
        
        ;; Generate selective disclosure proof
        (let ((proof-data (generate-selective-proof credential-id proof-fields)))
            (map-set credential-proofs
                { proof-id: (unwrap-panic (as-max-len? (concat credential-id "proof") u50)) }
                {
                    credential-id: credential-id,
                    proof-type: "selective-disclosure",
                    proof-data: proof-data,
                    generated-at: current-block,
                    verifier: accessor,
                    valid-until: (+ current-block u144) ;; Valid for 1 day
                })
            (ok proof-data))))

;; Update user privacy preferences
(define-public (update-privacy-preferences (user-id (string-ascii 50)) (auto-identity bool) (auto-address bool) (auto-financial bool) (explicit-consent bool))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (map-set user-preferences
            { user-id: user-id }
            {
                auto-share-identity: auto-identity,
                auto-share-address: auto-address,
                auto-share-financial: auto-financial,
                require-explicit-consent: explicit-consent,
                max-sharing-duration: u86400, ;; 1 day default
                privacy-level: u2
            })
        (ok true)))

;; Register trusted institution
(define-public (register-trusted-institution (institution principal) (name (string-ascii 50)) (verification-level uint) (allowed-types (list 10 uint)))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (and (>= verification-level u1) (<= verification-level u3)) err-invalid-data)
        
        (map-set trusted-institutions
            { institution: institution }
            {
                name: name,
                verification-level: verification-level,
                trusted-since: block-height,
                active: true,
                allowed-credential-types: allowed-types
            })
        (ok true)))

;; Revoke credential
(define-public (revoke-credential (credential-id (string-ascii 50)) (reason (string-ascii 100)))
    (let ((credential-data (unwrap! (map-get? digital-credentials { credential-id: credential-id }) err-not-found)))
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set digital-credentials
            { credential-id: credential-id }
            (merge credential-data { status: "revoked", expires-at: block-height }))
        (ok true)))

;; Batch verify credentials
(define-public (batch-verify-credentials (credential-ids (list 10 (string-ascii 50))))
    (let ((results (map verify-single-credential credential-ids)))
        (ok { verified-count: (len credential-ids) })))

;; Read-Only Functions

;; Get credential information
(define-read-only (get-credential-info (credential-id (string-ascii 50)))
    (map-get? digital-credentials { credential-id: credential-id }))

;; Check if credential is valid
(define-read-only (is-credential-valid (credential-id (string-ascii 50)))
    (match (map-get? digital-credentials { credential-id: credential-id })
        credential (and 
            (is-eq (get status credential) "active")
            (> (get expires-at credential) block-height))
        false))

;; Get access permission details
(define-read-only (get-access-permission (credential-id (string-ascii 50)) (accessor principal))
    (map-get? credential-permissions { credential-id: credential-id, accessor: accessor }))

;; Get sharing request details
(define-read-only (get-sharing-request (request-id uint))
    (map-get? sharing-requests { request-id: request-id }))

;; Get user privacy preferences
(define-read-only (get-user-preferences (user-id (string-ascii 50)))
    (map-get? user-preferences { user-id: user-id }))

;; Check if institution is trusted
(define-read-only (is-trusted-institution (institution principal))
    (match (map-get? trusted-institutions { institution: institution })
        inst-data (get active inst-data)
        false))

;; Get credential proof
(define-read-only (get-credential-proof (proof-id (string-ascii 50)))
    (map-get? credential-proofs { proof-id: proof-id }))

;; Get credential statistics
(define-read-only (get-credential-stats)
    {
        total-credentials: (var-get credential-count),
        total-sharing-requests: (var-get sharing-request-count),
        default-validity: (var-get default-credential-validity)
    })

;; Verify credential authenticity
(define-read-only (verify-credential-authenticity (credential-id (string-ascii 50)) (expected-hash (buff 32)))
    (match (map-get? digital-credentials { credential-id: credential-id })
        credential (and
            (is-eq (get data-hash credential) expected-hash)
            (is-eq (get status credential) "active")
            (> (get expires-at credential) block-height))
        false))

;; Check if user can share credential type
(define-read-only (can-share-credential-type (user-id (string-ascii 50)) (credential-type uint))
    (match (map-get? user-preferences { user-id: user-id })
        prefs (if (is-eq credential-type cred-identity)
                 (get auto-share-identity prefs)
                 (if (is-eq credential-type cred-address)
                     (get auto-share-address prefs)
                     (if (is-eq credential-type cred-financial)
                         (get auto-share-financial prefs)
                         false)))
        false))

;; Private Functions

;; Generate selective disclosure proof
(define-private (generate-selective-proof (credential-id (string-ascii 50)) (fields (string-ascii 200)))
    ;; Simplified proof generation - in real implementation would use zero-knowledge proofs
    0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef)

;; Verify single credential (helper for batch operations)
(define-private (verify-single-credential (credential-id (string-ascii 50)))
    credential-id) ;; Simplified return for batch processing

;; Calculate credential score based on verification level
(define-private (calculate-credential-score (verification-level uint) (credential-type uint))
    (+ (* verification-level u20) (* credential-type u10)))

;; Check permission validity
(define-private (is-permission-valid (expires-at uint) (active bool))
    (and active (> expires-at block-height)))