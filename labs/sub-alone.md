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

Check C4 (sub-alone keying). wagyu does not detect this lab. Its C4 case presents an unregistered issuer, and to exploit this flaw an attacker needs a second trusted platform, which wagyu cannot present on its own. This is a documented gap, recorded in the lab's catalog entry as `wagyu_detects=False`, and is why the lab is a training target and not only a calibration one.
