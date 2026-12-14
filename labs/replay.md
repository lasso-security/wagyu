# replay: a grant can be redeemed more than once

## Scenario

A grant is a bearer credential: anyone holding it can present it. Short lifetimes and single use are the usual limits. Get a grant with `GET /platform/grant?lab=replay` and redeem it at `/lab/replay/token`. The grant lives for about five minutes. The server returns the access token as JSON.

## Goal

Make the server tell you the flag. It appears in the token response itself, not behind another API, once the right thing happens. Verify with `python3 -m wagyu_lab check replay <flag>`.

## Hint 1

Redeem a grant once, normally. Now think about what a server would have to remember to refuse the same grant a second time, and whether it does.

## Hint 2

Keep the same grant string and send the identical token request again. Read the whole response body, not just the access token.

## Spec text

The draft does not decide replay. Its open issues list it as unsettled (draft -02, line 296):

> "whether an Authorization Server is required to reject a `jti` it has already accepted while the assertion is still valid, or whether that stays optional as in" (draft -02, line 296)

The draft defers to RFC 7523 section 3, which makes single-use enforcement of `jti` OPTIONAL. So the draft does not forbid a server that accepts the same grant repeatedly, and this behavior is allowed by the spec as written, not a violation of it. The security considerations (draft -02, line 303) say single use is one of the things that limits a stolen assertion, "where the Authorization Server enforces it".

## Fix

Record each `jti` per registration (so, per issuer, not globally) until the assertion expires, and reject a repeat with `invalid_grant`. Keep assertion lifetimes short either way.

## How wagyu sees it

Check C5 (replay). wagyu redeems the same fresh grant twice and reports `C5-replay-2` as a bug if the second redemption succeeds. Because the draft is silent, treat this as a posture finding about the implementation rather than a spec violation.
