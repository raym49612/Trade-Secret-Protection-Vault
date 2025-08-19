;; Trade Secret Protection Vault Smart Contract
;; This contract provides secure storage and access control for trade secrets

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-already-exists (err u103))
(define-constant err-invalid-input (err u104))
(define-constant err-expired (err u105))

;; Data Variables
(define-data-var vault-fee uint u1000000) ;; 1 STX in microSTX
(define-data-var next-secret-id uint u1)
(define-data-var timestamp-counter uint u1)

;; Data Maps
;; Store trade secret metadata and encrypted content
(define-map trade-secrets
  { secret-id: uint }
  {
    owner: principal,
    title: (string-ascii 100),
    description: (string-ascii 500),
    encrypted-content-hash: (buff 32),
    created-at: uint,
    access-level: (string-ascii 20), ;; "private", "shared", "public-proof"
    is-active: bool
  }
)

;; Store authorized users for shared secrets
(define-map secret-access
  { secret-id: uint, user: principal }
  { granted-at: uint }
)

;; Store proof of existence timestamps
(define-map proof-timestamps
  { content-hash: (buff 32) }
  { timestamp: uint, owner: principal }
)

;; Store access logs for auditing
(define-map access-logs
  { secret-id: uint, access-id: uint }
  { accessor: principal, timestamp: uint, action: (string-ascii 20) }
)

(define-map secret-access-count { secret-id: uint } { count: uint })

;; Helper function to get next timestamp
(define-private (get-next-timestamp)
  (let ((current-counter (var-get timestamp-counter)))
    (var-set timestamp-counter (+ current-counter u1))
    current-counter
  )
)

;; Public Functions

;; Store a new trade secret
(define-public (store-trade-secret 
  (title (string-ascii 100))
  (description (string-ascii 500))
  (encrypted-content-hash (buff 32))
  (access-level (string-ascii 20)))
  (let 
    ((secret-id (var-get next-secret-id))
     (current-time (get-next-timestamp)))
    
    ;; Validate inputs
    (asserts! (> (len title) u0) err-invalid-input)
    (asserts! (> (len encrypted-content-hash) u0) err-invalid-input)
    (asserts! (or (is-eq access-level "private") 
                  (is-eq access-level "shared") 
                  (is-eq access-level "public-proof")) err-invalid-input)
    
    ;; Pay storage fee
    (try! (stx-transfer? (var-get vault-fee) tx-sender contract-owner))
    
    ;; Store the trade secret
    (map-set trade-secrets
      { secret-id: secret-id }
      {
        owner: tx-sender,
        title: title,
        description: description,
        encrypted-content-hash: encrypted-content-hash,
        created-at: current-time,
        access-level: access-level,
        is-active: true
      }
    )
    
    ;; Store proof of existence
    (map-set proof-timestamps
      { content-hash: encrypted-content-hash }
      { timestamp: current-time, owner: tx-sender }
    )
    
    ;; Initialize access count
    (map-set secret-access-count { secret-id: secret-id } { count: u0 })
    
    ;; Increment next ID
    (var-set next-secret-id (+ secret-id u1))
    
    ;; Log creation
    (log-access secret-id tx-sender "created")
    
    (ok secret-id)
  )
)

;; Grant access to a trade secret
(define-public (grant-access 
  (secret-id uint)
  (user principal))
  (let ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) err-not-found)))
    
    ;; Only owner can grant access
    (asserts! (is-eq (get owner secret) tx-sender) err-unauthorized)
    
    ;; Secret must be active
    (asserts! (get is-active secret) err-not-found)
    
    ;; Must be shared access level
    (asserts! (is-eq (get access-level secret) "shared") err-unauthorized)
    
    ;; Grant access
    (map-set secret-access
      { secret-id: secret-id, user: user }
      { granted-at: (get-next-timestamp) }
    )
    
    ;; Log access grant
    (log-access secret-id tx-sender "granted")
    
    (ok true)
  )
)

;; Revoke access to a trade secret
(define-public (revoke-access (secret-id uint) (user principal))
  (let ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) err-not-found)))
    
    ;; Only owner can revoke access
    (asserts! (is-eq (get owner secret) tx-sender) err-unauthorized)
    
    ;; Remove access
    (map-delete secret-access { secret-id: secret-id, user: user })
    
    ;; Log access revocation
    (log-access secret-id tx-sender "revoked")
    
    (ok true)
  )
)

;; Access a trade secret (returns metadata only, not encrypted content)
(define-public (access-trade-secret (secret-id uint))
  (let 
    ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) err-not-found)))
    
    ;; Check if secret is active
    (asserts! (get is-active secret) err-not-found)
    
    ;; Check access rights
    (asserts! (or
      ;; Owner always has access
      (is-eq (get owner secret) tx-sender)
      ;; Public proof level allows read access to metadata
      (is-eq (get access-level secret) "public-proof")
      ;; Check if user has been granted access for shared secrets
      (and 
        (is-eq (get access-level secret) "shared")
        (is-some (map-get? secret-access { secret-id: secret-id, user: tx-sender }))
      )
    ) err-unauthorized)
    
    ;; Log access
    (log-access secret-id tx-sender "accessed")
    
    ;; Increment access count
    (let ((current-count (default-to u0 (get count (map-get? secret-access-count { secret-id: secret-id })))))
      (map-set secret-access-count { secret-id: secret-id } { count: (+ current-count u1) })
    )
    
    (ok {
      secret-id: secret-id,
      title: (get title secret),
      description: (get description secret),
      owner: (get owner secret),
      created-at: (get created-at secret),
      access-level: (get access-level secret)
    })
  )
)

;; Deactivate a trade secret
(define-public (deactivate-secret (secret-id uint))
  (let ((secret (unwrap! (map-get? trade-secrets { secret-id: secret-id }) err-not-found)))
    
    ;; Only owner can deactivate
    (asserts! (is-eq (get owner secret) tx-sender) err-unauthorized)
    
    ;; Update secret to inactive
    (map-set trade-secrets
      { secret-id: secret-id }
      (merge secret { is-active: false })
    )
    
    ;; Log deactivation
    (log-access secret-id tx-sender "deactivated")
    
    (ok true)
  )
)

;; Update vault fee (owner only)
(define-public (set-vault-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set vault-fee new-fee)
    (ok true)
  )
)

;; Read-only Functions

;; Get trade secret details
(define-read-only (get-trade-secret (secret-id uint))
  (map-get? trade-secrets { secret-id: secret-id })
)

;; Check if user has access to a secret
(define-read-only (has-access (secret-id uint) (user principal))
  (let ((secret (map-get? trade-secrets { secret-id: secret-id })))
    (match secret
      secret-data
      (or
        ;; Owner always has access
        (is-eq (get owner secret-data) user)
        ;; Public proof allows metadata access
        (is-eq (get access-level secret-data) "public-proof")
        ;; Check granted access for shared secrets
        (and 
          (is-eq (get access-level secret-data) "shared")
          (is-some (map-get? secret-access { secret-id: secret-id, user: user }))
        )
      )
      false
    )
  )
)

;; Verify proof of existence
(define-read-only (verify-proof-of-existence (content-hash (buff 32)))
  (map-get? proof-timestamps { content-hash: content-hash })
)

;; Get access count for a secret
(define-read-only (get-access-count (secret-id uint))
  (default-to u0 (get count (map-get? secret-access-count { secret-id: secret-id })))
)

;; Get current vault fee
(define-read-only (get-vault-fee)
  (var-get vault-fee)
)

;; Get next secret ID
(define-read-only (get-next-secret-id)
  (var-get next-secret-id)
)

;; Get current timestamp counter
(define-read-only (get-current-timestamp)
  (var-get timestamp-counter)
)

;; Get access details for a user
(define-read-only (get-user-access (secret-id uint) (user principal))
  (map-get? secret-access { secret-id: secret-id, user: user })
)

;; Private Functions

;; Log access events
(define-private (log-access (secret-id uint) (accessor principal) (action (string-ascii 20)))
  (let ((access-count (get-access-count secret-id)))
    (map-set access-logs
      { secret-id: secret-id, access-id: access-count }
      { 
        accessor: accessor, 
        timestamp: (get-next-timestamp),
        action: action
      }
    )
  )
)