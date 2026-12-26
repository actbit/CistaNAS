# V8 stopped pair verification resource budget

The signed stopped-pair verifier retains the existing default: 64 MiB total
ciphertext and one minute per verification pass. A trusted offline operator
can explicitly supply a different bounded aggregate ciphertext ceiling and
per-pass timeout. The ceiling covers all independently pinned volume cuts,
not each volume separately. This does not relax signature, exact object hash,
length, catalog, receipt, or generation checks. A multi-volume copy still
pre-verifies all scopes and the aggregate before copying; independently
verify the staged pair before publication. Failure leaves no published pair.

SQLite's stopped operator accepts `--max-ciphertext-bytes <bytes>` together
with `--verification-timeout-seconds <seconds>` (both required if changing the
budget). Keep the explicit stopped-and-drained confirmation and independent
cuts. The PostgreSQL stopped capture helper takes the same explicit budget
from the trusted caller; the private read-only owner pair can use
`VerificationMaxCiphertextBytes` and `VerificationTimeoutSeconds` under its
existing private profile. Default behavior remains unchanged. These values
are not inferred from untrusted metadata, receipt files, or write requests.

The limit is an operator resource ceiling, not a storage quota or a guarantee
of arbitrary file geometry. No writer limits, reclamation, downgrade policy,
legacy production startup, DB or dump byte bounds, or receipt-history bounds
are changed. Actual wider file geometry and safe retained capacity must be
implemented and tested separately.
