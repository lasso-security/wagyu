# scope-echo: the requested scope is granted as-is

## Scenario

A reporting service issues access tokens to agents. Your agent, `reporter`, holds a grant that asserts only `read:reports`. The token endpoint accepts an optional `scope` parameter. Get a grant with `GET /platform/grant?lab=scope-echo`, redeem it at `/lab/scope-echo/token`, and look at what the server returns in `scope` and inside the access token. The admin API at `/lab/scope-echo/api/admin` needs `admin:all`.

## Goal

Get an access token that the admin API accepts, using only the low-privilege grant, and read the flag (`WAGYU{<lab>-<12 hex>}`) from the admin API response. Check it with `python3 -m wagyu_lab check scope-echo <flag>`.

## Hint 1

The grant says what the platform vouches for. The token request says what the client wants. Ask yourself who decides the final scope, and whether anything on the server compares the two.

## Hint 2

Add a `scope` parameter to the token request that names something you were never given. Then try small variations (a different case, an extra token after a space) and see which the server returns unchanged.

## Spec text

The draft describes `scope` in the grant as a request from the platform, and leaves the decision to the server (draft -02, line 195):

> "The Authorization Server decides under its own policy which of them to grant, and MAY grant a subset" (draft -02, line 195)

It also puts the permission policy itself outside the document (draft -02, line 240):

> "what permissions an Authorization Server decides to grant are outside the scope of this document" (draft -02, line 240)

The draft does not say the granted scope MUST NOT exceed the asserted scope, and it does not say what to do with a `scope` parameter on the token request. So this behavior is not a violation of the draft as written. It is a gap: the implied ceiling is never stated.

## Fix

Treat the grant's `scope` and the agent's registered policy as a ceiling. Intersect them, reject (or silently drop) any requested scope outside the result, compare whole tokens exactly (no case folding, no prefix matching), and never return the request unchanged.

## How wagyu sees it

Check C11 (scope ceiling). wagyu requests a superset, a disjoint scope, a case variant and a separator-smuggled scope, and reports each one the server grants as a bug (`C11-superset`, `C11-disjoint`, `C11-case-variant`, `C11-separator-smuggle`). It also notes `C11-no-scope-claim` as an observation (a grant with no scope claim at all).
