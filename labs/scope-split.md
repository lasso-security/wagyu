# scope-split: a prefix check and a whitespace-splitting resource

## Scenario

This server does check the requested scope, so asking for `admin:all` outright fails. But two components disagree about what a scope string is. The token endpoint splits the requested scope on single spaces and accepts each token if it starts with (is prefixed by) a scope you are allowed. The admin API splits the granted scope on any whitespace. Get a grant with `GET /platform/grant?lab=scope-split` and redeem it at `/lab/scope-split/token`.

## Goal

Obtain a token that the admin API at `/lab/scope-split/api/admin` accepts, and read the flag. Verify it with `python3 -m wagyu_lab check scope-split <flag>`.

## Hint 1

The token endpoint tokenizes on one character, the resource server on a wider set. What other whitespace characters could sit inside what the endpoint sees as a single token?

## Hint 2

The endpoint is happy if each token starts with something you are allowed. The scope value is returned verbatim in the access token. Can you build one "token" that starts with `read:reports` yet is read as two scopes by the resource server?

## Spec text

Scope syntax comes from RFC 6749 (space-separated). The draft only describes the asserted scope as a list and leaves enforcement to the server (draft -02, line 195):

> "A space-separated list of scopes" (draft -02, line 195)

> "The Authorization Server decides under its own policy which of them to grant, and MAY grant a subset" (draft -02, line 195)

Permissions are also outside the document (draft -02, line 240):

> "what permissions an Authorization Server decides to grant are outside the scope of this document" (draft -02, line 240)

The draft does not say how the server and its resource servers must agree on scope parsing, and it does not forbid the behavior in this lab. It is a spec gap and an implementation bug together.

## Fix

Validate each scope against the RFC 6749 scope-token grammar (printable ASCII, no space, no control characters), and compare whole tokens, never prefixes. Store the granted scope as a list or re-serialize from validated tokens. Make every resource server parse scopes the same way as the issuer.

## How wagyu sees it

Check C11 (scope ceiling), case `C11-separator-smuggle`: wagyu requests a scope with an extra scope hidden behind a TAB and reports the lab as a bug when the server grants it. The plain superset case is correctly rejected here.
