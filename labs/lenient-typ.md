# lenient-typ: any signed JWT is accepted as a grant

## Scenario

`platform.example` signs more than WAGs. It also issues ordinary ID tokens, for example one for `admin-bot`, at `GET /platform/id-token?lab=lenient-typ`. A WAG is supposed to have its own JWT type so an ID token cannot be mistaken for one. Get both a grant (`/platform/grant?lab=lenient-typ`) and an ID token and compare their headers and claims. Token endpoint: `/lab/lenient-typ/token`.

## Goal

Use the ID token to obtain access, and read the flag from the admin API at `/lab/lenient-typ/api/admin`. Verify with `python3 -m wagyu_lab check lenient-typ <flag>`.

## Hint 1

The ID token is signed by the same platform key as the grants. Compare the two headers. What would a strict server look at to tell them apart?

## Hint 2

The ID token has no scope claim, so a scope request from the token endpoint will matter. Ask for the one you want and see whether the server cares what kind of JWT you handed it.

## Spec text

The draft reserves the type for grants (draft -02, line 178 and line 235):

> "A Workload Identity Provider MUST NOT use this type for any other kind of JWT." (draft -02, line 178)

> "MUST reject an assertion whose `typ` header is not `oauth-wag+jwt`" (draft -02, line 235)

Rejecting wrong types is a MUST for the server. An implementation that checks only the signature lets a token minted for another purpose act as a grant.

## Fix

Require `typ` to equal `oauth-wag+jwt` exactly, before registration lookup consumes anything else, and reject every other value, including `JWT`, `at+jwt`, `wag+jwt` and a missing header.

## How wagyu sees it

Check C1 (typ confusion). wagyu sends otherwise valid grants with other `typ` values (`wag+jwt`, `jwt`, `at+jwt`, `JWT`, absent) and reports each accepted one as a bug (`C1-typ-wag+jwt`, `C1-typ-jwt`, `C1-typ-at+jwt`, `C1-typ-JWT`, `C1-typ-absent`).
