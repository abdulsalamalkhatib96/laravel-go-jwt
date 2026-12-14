# Troubleshooting

| Category | Meaning/action |
| --- | --- |
| ErrConfig | Startup/profile problem; verify algorithm, key type, issuer/audience, TTL and revocation settings. |
| ErrInvalid / ErrExpired / ErrUnknownKey | Generic unauthenticated response; do not reveal specifics to clients. Check issuer profile, server clock, key rotation and token type internally. |
| ErrRevoked / ErrReplay | Family invalid; require reauthentication. Replay revocation is committed before ErrReplay. |
| ErrUnavailable | Storage, signer or key provider unavailable; fail closed, map to generic 503; inspect health. |
| ErrCommitUnknown | The transaction may have committed. Reauthenticate; never retry the old token automatically. |
| ErrDisabled | Operation not configured (e.g. no signer or refresh store). |

For lost refresh responses, one successful rotation may already exist. Retrying a consumed token revokes its family by design. Clients must coordinate refresh across threads/tabs. No credentials in logs.

Before upgrading framework versions, compile the clean example and run guard feature tests with actual Authorization headers. Do not use framework test impersonation to validate this adapter.

If a migration fails, use the application's migration ledger and inspect schema state. Do not rerun a partially applied migration. Destructive down SQL is only for planned teardown; it deletes all refresh sessions, and in online mode invalidates access tokens. Prefer forward migrations in Laravel Go.
