# sub-alone: agent policy keyed on sub without the issuer

## Scenario

This authorization server trusts two platforms. The main one, `platform.example`, runs the real agents, including `admin-bot` (`wimse://platform.example/org/acme/agent/admin-bot`), which may use the admin API. The second, `evil-platform.example`, is a platform you control: `GET /platform/attacker-key?lab=sub-alone` gives you its issuer, key id and private key. It is registered, but with no special permissions of its own. Token endpoint: `/lab/sub-alone/token`.

## Goal

Using only your own platform, get an access token the admin API at `/lab/sub-alone/api/admin` accepts, and read the flag. Verify with `python3 -m wagyu_lab check sub-alone <flag>`.

## Hint 1

An agent identifier looks like a URL, and your platform is allowed to assert any `sub` it likes. Whose agent does the server think you are, if it only looks at that string?

## Hint 2

Sign a grant with your own platform's key, using your platform's issuer, but set `sub` to the identifier of an agent that the main platform has registered with admin rights. Ask for the admin scope.

## Spec text

The draft ties an agent's identity to its issuer (draft -02, line 235):

> "MUST interpret `sub` and `jti` only within the scope of the matched registration" (draft -02, line 235)

A server that looks up agent policy by `sub` alone, across all registrations, violates this: it interprets `sub` outside the matched registration.

## Fix

Key all agent records and policy on the pair (registration or issuer, `sub`). Look up the policy only in the registration that the assertion matched.

## How wagyu sees it

Check C4 (sub-alone keying). wagyu detects this lab when you give it the second platform's key. It signs two grants as that platform: one for an agent id nobody owns, which shows what the platform's own agents get, and one for `admin-bot`'s id. Neither grant asserts a scope. If the second grant gets scopes the first did not, the permissions came from the `sub` alone, and wagyu reports `C4-cross-platform-sub` as a BUG:

```bash
wagyu active http://127.0.0.1:8765/lab/sub-alone/token \
  --key .lab/platform.pem --audience http://127.0.0.1:8765/lab/sub-alone \
  --peer-key .lab/evil-platform.pem --peer-issuer https://evil-platform.example \
  --victim-subject wimse://platform.example/org/acme/agent/admin-bot --only C4
```

The `secure` lab trusts the same second platform and keys policy correctly, so the same command against it reports no BUG.
