"""Calibration: run wagyu (passive and active) against every lab and compare
with each lab's declared expectations in wagyu_lab.labs.LABS."""

from __future__ import annotations

import threading

import pytest

from wagyu.forge import build_corpus
from wagyu.passive import scan
from wagyu.runner import http_submitter, run_corpus
from wagyu_lab.labs import LABS, PLATFORM
from wagyu_lab.server import base_url, make_server
from wagyu_lab.state import LabState

SUBJECT = "wimse://platform.example/org/acme/agent/low-priv"


class _Lab:
    def __init__(self, base, state):
        self.base = base
        self.state = state


@pytest.fixture(scope="module")
def lab_server(tmp_path_factory):
    state = LabState(tmp_path_factory.mktemp("lab"))
    server = make_server("127.0.0.1", 0, state)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield _Lab(base_url(server), state)
    finally:
        server.shutdown()
        server.server_close()
        t.join(5)


def run_active(lab_server, name):
    issuer = f"{lab_server.base}/lab/{name}"
    _, cases = build_corpus(issuer=PLATFORM, audience=issuer, subject=SUBJECT,
                            signer=lab_server.state.platform)
    outcomes = run_corpus(cases, http_submitter(f"{issuer}/token"))
    bugs = {o.case for o in outcomes if o.verdict == "BUG"}
    observed = {o.case for o in outcomes if o.verdict == "observe"}
    other = {(o.case, o.verdict) for o in outcomes
             if o.verdict in ("CONTROL-FAIL", "inconclusive")}
    return bugs, observed, other


def run_passive(lab_server, name):
    res = scan(f"{lab_server.base}/lab/{name}/mcp", allow_private=True)
    return {(f.check_id, f.title) for f in res.findings if f.status in ("fail", "warn")}


@pytest.mark.parametrize("name", sorted(LABS))
def test_wagyu_matches_lab_contract(lab_server, name):
    lab = LABS[name]
    bugs, observed, other = run_active(lab_server, name)
    assert bugs == lab.expect_bugs, f"{name}: wagyu BUGs {sorted(bugs)}"
    assert observed == lab.expect_observe
    assert not other, f"{name}: CONTROL-FAIL/inconclusive {other}"
    assert run_passive(lab_server, name) == lab.expect_passive


def test_undetected_labs_stay_undetected(lab_server):
    # When wagyu learns C4-with-a-second-platform or C8, this fails on purpose:
    # update the lab's expectations and flip wagyu_detects.
    for lab in LABS.values():
        if not lab.wagyu_detects:
            bugs, _, _ = run_active(lab_server, lab.name)
            assert bugs == set(), f"{lab.name} is now detected: update labs.py"


def test_second_run_is_identical(lab_server):
    assert run_active(lab_server, "replay") == run_active(lab_server, "replay")
