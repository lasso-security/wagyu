# alg-confusion: alg none and HS256 accepted

## Scenario

The server verifies the signature on every grant, but it lets the `alg` header field choose how. That is the oldest trick in JWT. Get a sample grant from `GET /platform/grant?lab=alg-confusion`, then inspect its header and think about which algorithms a server might still honor. Token endpoint: `/lab/alg-confusion/token`. You do not hold the platform's private key.

## Goal

Get a token the admin API at `/lab/alg-confusion/api/admin` accepts, and read the flag. Verify with `python3 -m wagyu_lab check alg-confusion <flag>`.

## Hint 1

The header says how the signature should be checked. What is the weakest value you could put there that a careless server might still treat as valid?

## Hint 2

You only need to forge a grant for an agent that is allowed admin. Keep every other claim correct (`iss`, `aud`, `exp`, `jti`, `typ`), change `alg`, and send a signature that matches that algorithm's definition (including the empty one).

## Spec text

The draft pins the key source and the type, and shows ES256 in its example (draft -02, line 235 and line 209):

> "MUST verify the signature only under a key configured or retrieved for the matched registration's issuer identifier" (draft -02, line 235)

> "alg": "ES256" (draft -02, line 209)

Accepting `alg: none`, or verifying an HMAC with the platform's public key, means the signature is not really being verified against that configured key. The draft does not name this case explicitly. Because the registration decides the key, it follows (our reading) that a verifier should also decide the algorithm from the registration, not from the assertion.

## Fix

Fix the allowed algorithms per registration (ES256 here), reject everything else before touching the signature, never accept `none`, and never use a public key as an HMAC secret.

## How wagyu sees it

Check C2 (algorithm handling). wagyu sends a grant with `alg: none` and an HS256 grant keyed with the public key, and reports `C2-alg-none` and `C2-alg-hs256` as bugs for any it accepts.
