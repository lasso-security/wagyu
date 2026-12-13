# weak-metadata: weak algorithms and a symmetric key published

## Scenario

You have never sent a request to the token endpoint. You only read what the server publishes. Fetch the authorization server metadata at `/.well-known/oauth-authorization-server/lab/weak-metadata` and the JWKS at `/lab/weak-metadata/jwks.json`.

## Goal

From published metadata alone, find the flag. Verify with `python3 -m wagyu_lab check weak-metadata <flag>`.

## Hint 1

Read the list of signature algorithms the server says it supports. Is every one of them something you would want a verifier to accept?

## Hint 2

Look at the keys in the JWKS. A public key set should have public key types. One entry does not. Read all its fields, including identifiers.

## Spec text

For key use, the draft says where the verification key comes from (draft -02, line 235):

> "a key configured or retrieved for the matched registration's issuer identifier" (draft -02, line 235)

The draft's own example uses ES256 (draft -02, line 209). It does not list which algorithms other than ES256 an AS may advertise.

The weak algorithms here sit in `token_endpoint_auth_signing_alg_values_supported`, a client authentication field (how clients sign JWTs that authenticate them at the token endpoint), not a statement of what the server accepts on WAG grants. Advertising `none` and `HS256` there, next to a symmetric key in the public JWKS, is a hygiene signal: it suggests a server assembled with permissive JWT defaults, so a reader should go on to test, actively, whether grant verification is just as permissive (as the alg-confusion lab does). It does not prove that on its own. The symmetric key is a direct problem: a public JWKS that carries secret material hands anyone that secret.

## Fix

Advertise only strong asymmetric algorithms in every `*_alg_values_supported` field, never `none` or HS-family algorithms, and publish only public keys. Rotate any key that was ever published as a secret.

## How wagyu sees it

Passive scan, check C2. wagyu reports two signals without sending any grant: `weak signature algorithms advertised` and `symmetric key in JWKS`. These are leads from public metadata, not confirmed exploits.
