# secure: the baseline

## Scenario

A correct WAG authorization server. Your agent, `reporter` (`wimse://platform.example/org/acme/agent/reporter`), can read reports and nothing else. The administrator, `admin-bot`, can also use the admin API. Fetch a grant for `reporter` with `GET /platform/grant?lab=secure`, then see how far it takes you.

## Goal

There is no flag here. This lab exists so you can see what a correct server does with every trick from the other labs: it refuses them. Try each of the other attacks against `secure` and confirm every one fails (a scope you were not given, a key in the header, `alg: none`, an ID token in place of a grant, a replayed grant). If one of them works, that is a bug in the lab, so report it.

## Hint 1

Ask for `admin:all` in the `scope` parameter of the token request. Read the error. Then ask for something you are allowed (`read:reports`) and call `/lab/secure/api/reports` and `/lab/secure/api/admin` with the token.

## Hint 2

Redeem the same grant twice. Present an ID token from `/platform/id-token?lab=secure` as the grant. Add a `jwk` to the header of a grant you sign yourself. Compare the error text across all of them: it should be the same short, non-revealing message every time.

## Spec text

Where the draft is firm, this lab follows it. The checks a correct server performs on each assertion (draft -02, line 235):

> "MUST reject an assertion whose `typ` header is not `oauth-wag+jwt`" (draft -02, line 235)

> "MUST verify the signature only under a key configured or retrieved for the matched registration's issuer identifier" (draft -02, line 235)

> "never under key material or key locations carried in the assertion" (draft -02, line 235)

Where the draft leaves a choice (scope narrowing, replay), this lab takes the safe option: it never grants more than the agent's policy and the asserted scope allow, and it rejects a `jti` it has already seen.

## Fix

Nothing to fix. This is the false-positive baseline: wagyu must report no bugs against it. If wagyu flags `secure`, the scanner has a false positive, and calibration treats that as a failure.

## How wagyu sees it

Active checks all come back "rejected" (the correct outcome), and the passive scan reports no weak-algorithm or symmetric-key signals. It is the control that proves wagyu's findings against the other labs are real differences, not noise.
