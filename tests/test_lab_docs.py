import re
from pathlib import Path

import pytest

from wagyu_lab.labs import LABS

LABS_DIR = Path(__file__).resolve().parent.parent / "labs"
HEADINGS = ["## Scenario", "## Goal", "## Hint 1", "## Hint 2", "## Spec text", "## Fix",
            "## How wagyu sees it"]
FLAG = re.compile(r"WAGYU\{[a-z-]+-[0-9a-f]{12}\}")
# A local copy of draft -02 (gitignored). The citations are to
# https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02
DRAFT = (LABS_DIR.parent.parent / "external/draft-carleton/"
         "draft-carleton-workload-authz-grant.md")


def _draft_lines():
    if not DRAFT.is_file():
        pytest.skip(f"local draft -02 copy not present at {DRAFT} (gitignored); "
                    f"line citations cannot be checked on a clean clone")
    return DRAFT.read_text().splitlines()


def test_every_lab_has_a_complete_writeup():
    for name in LABS:
        text = (LABS_DIR / f"{name}.md").read_text()
        positions = [text.index(h) for h in HEADINGS]
        assert positions == sorted(positions), name
        assert not FLAG.search(text), name
        assert "—" not in text and "–" not in text, name


def test_readme_and_no_dashes():
    for p in [LABS_DIR / "README.md", LABS_DIR.parent / "README.md"]:
        text = p.read_text()
        assert "—" not in text and "–" not in text, p
        assert not FLAG.search(text), p
    readme = (LABS_DIR / "README.md").read_text()
    for name in LABS:
        assert f"{name}.md" in readme, name
    assert "Playground: wagyu-lab" in (LABS_DIR.parent / "README.md").read_text()


def test_spec_quotes_cite_real_lines():
    spec = _draft_lines()
    for name in LABS:
        for m in re.finditer(r"\(draft -02, line (\d+)\)", (LABS_DIR / f"{name}.md").read_text()):
            assert 1 <= int(m.group(1)) <= len(spec), (name, m.group(0))


def test_no_violation_claim_where_spec_is_silent():
    for name in ("scope-echo", "scope-split", "replay", "error-oracle"):
        spec = (LABS_DIR / f"{name}.md").read_text().split("## Spec text")[1].split("## Fix")[0]
        assert "MUST NOT" not in spec or "does not say" in spec, name
        assert "does not forbid" in spec or "does not say" in spec, name


def test_quotes_are_verbatim_at_cited_line():
    spec = _draft_lines()
    n_quotes = 0
    for name in LABS:
        text = (LABS_DIR / f"{name}.md").read_text()
        for m in re.finditer(r'^> "(.+)" \(draft -02, line (\d+)\)$', text, re.M):
            n_quotes += 1
            assert m.group(1) in spec[int(m.group(2)) - 1], (name, m.group(0))
    assert n_quotes >= 15
