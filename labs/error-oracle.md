# error-oracle: verbose errors lead to a leaked staging key

## Scenario

An unauthenticated stranger sends a junk assertion to the token endpoint and reads the error. This server's errors are very helpful, perhaps too helpful. Token endpoint: `/lab/error-oracle/token`. The server also trusts a second platform used for staging.

## Goal

Without ever holding a valid grant from `platform.example`, get an access token that the admin API at `/lab/error-oracle/api/admin` accepts, and read the flag. Verify with `python3 -m wagyu_lab check error-oracle <flag>`.

## Hint 1

Send something that cannot possibly be a grant and read the full `error_description`. Write down every fact it tells you about the server, then follow every link it gives.

## Hint 2

One of the documents the error points at is meant for developers of a test platform. If a trusted test platform has a signing key published in a doc, and its default permissions are generous, what grant could you sign?

## Spec text

The draft asks servers to be informative (draft -02, line 269):

> "the Authorization Server SHOULD indicate in `error_description`" (draft -02, line 269)

> "who must act" (draft -02, line 269)

It says to name who must act, and to include an `error_uri` link when an action can resolve the issue. The draft does not forbid listing trusted issuers in errors, and in its own security considerations it names the cost (draft -02, line 308):

> "tell any presenter which Workload Identity Providers an Authorization Server trusts" (draft -02, line 308)

So an informative error is an accepted trade off, not a violation. The real bug in this lab is the combination: errors that name the trusted issuer, plus a staging registration whose private key is published in the docs and whose default permissions include admin.

## Fix

Return a generic `error_description` to unauthenticated presenters (who must act, but not which issuers are trusted or which checks failed), keep onboarding docs behind authentication, never publish a private key for a registration the production server trusts, and give default registrations least privilege.

## How wagyu sees it

Check C8 (error oracle). wagyu reads the errors the way a stranger would, with two grants:

- `C8-unknown-issuer` comes from an issuer nobody registered. If the error names an issuer the target trusts, wagyu reports a BUG and prints any `error_uri` it was given. The draft does not forbid this, so it is a spec gap, but handing the whole trust list to a stranger is the first step of this lab's attack chain.
- `C8-bad-signature` comes from the trusted issuer with the wrong key. If its error differs from the unknown issuer's, a stranger can test which issuers are trusted. The draft accepts that trade-off, so wagyu records it as `observe`, not a BUG.

wagyu stops at the error. Following the link to the published staging key is left to you.
