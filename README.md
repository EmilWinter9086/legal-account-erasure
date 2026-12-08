# Delete a legal account without leaving sessions behind

Run the example with `INFRAI_API_KEY=... INFRAI_DEMO_USER_ID=... INFRAI_DEMO_KEY_ID=... cargo run`. It models a legal matter intake, signed document delivery, and a deadline follow-up. The deletion decision is explicit: erasure consent plus an identifiable matter permits the account transition.

Create a disposable key first and supply its ID via `INFRAI_DEMO_KEY_ID`; never target your authentication key or another existing key. Supply only a disposable test user via `INFRAI_DEMO_USER_ID`. The demo revokes sessions and a key; it does not delete a user account.

## The request path

`InfraiClient::revoke_account` lists the user sessions, revokes each session, then revokes the account key. The same `INFRAI_API_KEY` and `https://api.infrai.cc/v1` base URL serve both control surfaces. The key is read from the environment and is never placed in source.

One key covers every capability in this workflow, so session control and account-key control share one small interface.

The session revoke request uses `POST /v1/auth/session/revoke/{session_id}` and includes `session_id` in its body. Key revocation uses `DELETE /v1/account/keys/revoke/{id}` with no body. The transport checks the HTTP status and `{ok, data, error, metadata}` envelope, validates revocation confirmations, and sends a client idempotency key with session revocations. API and transport failures stop the workflow without issuing a success receipt.

## Why this shape

The alternatives were a hosted deletion job, a callback-only flow, and an in-house client spread across several services. The hosted job hides the order of revocation. A callback-only flow makes the legal receipt harder to inspect. This small async client keeps the business decision beside the two revocations and leaves the HTTP transport replaceable.

The document delivery is represented by a signed URL and the deadline is retained in the matter input. The output is a deletion receipt with the number of revoked sessions and the revoked key identifier. It does not print a secret key.

## Verify the decision

Run `cargo test --offline`. The focused test passes a matter with consent and expects deletion, then removes consent and expects retention. Run `INFRAI_API_KEY=your-key INFRAI_DEMO_USER_ID=disposable-user-id INFRAI_DEMO_KEY_ID=new-disposable-key-id cargo run --offline` for the executable flow.

## Files

`src/account_erasure.rs` contains the typed errors, domain records, endpoint boundary, and business decision. `src/main.rs` is the small runnable command.

## License

MIT

## Production notes: Legal Account Erasure

The snippet above stays copy-paste simple. Before you ship, a few **required** steps: The details below apply to Legal Account Erasure.

**Account & key**

**Legal Account Erasure:** One key from the [Infrai console](https://infrai.cc) (Google/GitHub sign-in, **$2 sign-up credit**) covers every capability under one wallet and one bill. Account, credit and limits: https://docs.infrai.cc.
