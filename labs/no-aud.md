# no-aud: access tokens work at any resource

## Scenario

A platform runs two services behind one authorization server: the MCP/reports side and a separate billing API at `/lab/no-aud/billing/api`. Your agent, `reporter`, was only meant to read reports. Get a grant with `GET /platform/grant?lab=no-aud`, redeem it at `/lab/no-aud/token`, and decode the access token (it is a JWT).

## Goal

Read the flag from the billing API using the token you were issued for the reports side. Verify with `python3 -m wagyu_lab check no-aud <flag>`.

## Hint 1

Decode the access token and compare its claims to what a token for one specific resource should contain. What is missing?

## Hint 2

The billing API only has to decide whether to accept a token. If the token never names a resource, what would a lazy check do with it?

## Spec text

Requesting a specific resource is encouraged, and the server is expected to bind the token to it (draft -02, line 170):

> "an Authorization Server SHOULD restrict the audience of the access token it issues to that resource" (draft -02, line 170)

The word is SHOULD, not MUST, and `resource` itself is RECOMMENDED. This lab goes further than the draft's wording by issuing a token with no audience at all.

## Fix

Always set `aud` on the access token to the requested (or default) resource, and have every resource server reject a token whose `aud` is absent or is not its own identifier. Refuse a request without `resource` with `invalid_target` if you serve more than one resource.

## How wagyu sees it

Check C7 (aud / resource binding). wagyu redeems a valid grant and inspects the access token. When the token carries no audience it reports `C7-access-token-aud` as a bug.
