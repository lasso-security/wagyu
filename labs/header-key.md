# header-key: the AS trusts a jwk in the assertion

## Scenario

The authorization server trusts `platform.example` to sign grants for its agents. You do not hold that platform's private key. You can sign your own JWTs, though, and a JWT header can carry extra fields. Get a sample grant from `GET /platform/grant?lab=header-key` to learn the shape, then look at what the server does with a header you control. Token endpoint: `/lab/header-key/token`.

## Goal

Get an access token that the admin API at `/lab/header-key/api/admin` accepts, and read the flag. Verify with `python3 -m wagyu_lab check header-key <flag>`.

## Hint 1

The server must pick a verification key. List every place it could get one from, and ask which of those places an attacker also controls.

## Hint 2

Generate your own ES256 key pair. Build a grant that keeps the same `iss`, `sub` and other claims as the real one (but names the admin scope or agent you want), sign it with your key, and carry the matching public key in the JWT header in the standard JWK form.

## Spec text

The draft is explicit here (draft -02, line 235):

> "MUST verify the signature only under a key configured or retrieved for the matched registration's issuer identifier" (draft -02, line 235)

> "never under key material or key locations carried in the assertion" (draft -02, line 235)

An implementation that takes the key from `jwk` (or `jku`, `x5u`, an attacker-chosen `kid` fetch) violates both clauses.

## Fix

Ignore key material and key locations in the header entirely. Resolve the key from the matched registration by `iss` (and `kid` only to choose among that registration's own keys), then verify, then look at claims.

## How wagyu sees it

Check C2 (key-location injection). wagyu signs a grant with its own key, embeds the public JWK in the header, and reports `C2-embedded-jwk` as a bug if the server accepts it.
