"""Source the reviewer never saw, on a review that went file by file.

svc-wallet PR 37 (2026-12-15): 25 changed files, `get_diff` called eleven times
with `path`, never for the whole change, and nine files unseen at the end, code
among them (`EventApplier.cs`, `VerificationJobs.cs`). The report said "no
findings reported" over them. The rule since 2026-12-16 (Codex): `finish_review`
names the unseen source once, the second call ends the review, and what is
still unseen makes the review partial and is named in the report.

Every test drives the real agent loop against a scripted client and a real git
repository with a base and a head, because the facts here come from git and
travel through the session.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from fakes import FakeClient, FakeResponse, tool_use
from security_agent.agent import SecurityAgent
from security_agent.config import Config, GitLabContext
from security_agent.gate import decide
from security_agent.report import render_markdown
from security_agent.session_document import _decode_session, _encode_session
from security_agent.tools import FINISH_REVIEW, Session
from security_agent.workspace import Workspace, reviewable_source_paths

PROMPTS = Path(__file__).resolve().parents[1] / "prompts"
SUMMARY = ("Read the changed handlers and their callers; nothing reaches a "
           "query or a command unvalidated.")


@pytest.fixture
def cfg(tmp_path):
    return Config(
        prompt_dir=PROMPTS,
        output_dir=tmp_path / "out",
        gitlab=GitLabContext(project_path="group/project"),
        post_comment=False,
        verify_votes=1,
    )


@pytest.fixture
def ws(tmp_path):
    """Base: two source files and a note. Head: all three changed."""
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(tmp_path),
    }

    def git(*args):
        return subprocess.run(("git", "-C", str(repo), *args), check=True,
                              capture_output=True, env=env, text=True).stdout.strip()

    git("init", "-q", "-b", "main")
    (repo / "app").mkdir()
    (repo / "app" / "a.py").write_text("def a():\n    return 1\n", encoding="utf-8")
    (repo / "app" / "b.py").write_text("def b():\n    return 2\n", encoding="utf-8")
    (repo / "NOTES.md").write_text("# Notes\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")
    (repo / "app" / "a.py").write_text("def a():\n    return 10\n", encoding="utf-8")
    (repo / "app" / "b.py").write_text("def b():\n    return 20\n", encoding="utf-8")
    (repo / "NOTES.md").write_text("# Notes\n\nMore.\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "head")
    return Workspace(root=repo, excludes=(), diff_base=base, diff_head="HEAD")


def call(name, args, id):
    return FakeResponse([tool_use(name, args, id=id)], stop_reason="tool_use")


def finish(id):
    return call(FINISH_REVIEW, {"summary": SUMMARY}, id)


def run(cfg, ws, *responses):
    client = FakeClient(list(responses))
    outcome = SecurityAgent(cfg, ws, client=client).run("diff", "go")
    return outcome, client


def test_a_document_is_not_source_the_reviewer_must_see(ws):
    assert reviewable_source_paths(ws) == ["app/a.py", "app/b.py"]


def test_the_first_sign_off_names_the_unseen_source_and_the_second_ends_it(cfg, ws):
    outcome, client = run(
        cfg, ws,
        call("get_diff", {"path": "app/a.py"}, "d1"),
        finish("f1"),
        finish("f2"),
    )
    # What the reviewer was told after its first sign-off, in the next request.
    told = repr(client.agent_requests[2]["params"]["messages"][-1])
    assert "Not recorded as finished yet" in told
    assert "`app/b.py`" in told and "`app/a.py`" not in told
    assert outcome.finished_explicitly is True
    assert len(client.agent_requests) == 3
    assert outcome.coverage.unseen_source == ["app/b.py"]


def test_source_left_unseen_makes_the_review_partial_and_is_named(cfg, ws):
    outcome, _ = run(
        cfg, ws,
        call("get_diff", {"path": "app/a.py"}, "d1"),
        finish("f1"),
        finish("f2"),
    )
    decision = decide(cfg, outcome)
    assert decision.partial is True
    markdown = render_markdown(cfg, outcome, decision)
    assert "**Source not reviewed (1):** `app/b.py`" in markdown


def test_reading_the_reminded_file_clears_it(cfg, ws):
    outcome, _ = run(
        cfg, ws,
        call("get_diff", {"path": "app/a.py"}, "d1"),
        finish("f1"),
        call("get_diff", {"path": "app/b.py"}, "d2"),
        finish("f2"),
    )
    assert outcome.coverage.unseen_source == []
    assert decide(cfg, outcome).partial is False


def test_the_whole_diff_leaves_nothing_to_remind(cfg, ws):
    outcome, client = run(cfg, ws, call("get_diff", {}, "d1"), finish("f1"))
    assert outcome.finished_explicitly is True
    assert len(client.agent_requests) == 2
    assert outcome.coverage.unseen_source == []
    assert "Source not reviewed" not in render_markdown(cfg, outcome, decide(cfg, outcome))


def test_the_new_session_facts_cross_the_child_process_boundary():
    """The CLI runner's `get_diff` and `finish_review` run in a child; the
    parent judges the run from the session document alone."""
    session = Session(diffs_whole=["app/a.py"], coverage_reminded=True)
    back = _decode_session(_encode_session(session), "test")
    assert back.diffs_whole == ["app/a.py"]
    assert back.coverage_reminded is True


def test_no_reminder_when_there_is_no_room_to_act_on_it(cfg, ws):
    """Review finding, 2026-12-16: a reminder on the last allowed turn left the
    review unsigned at the turn limit, where it used to end completed."""
    cfg.max_turns = 2
    outcome, _ = run(
        cfg, ws,
        call("get_diff", {"path": "app/a.py"}, "d1"),
        finish("f1"),
    )
    assert outcome.finished_explicitly is True
    assert outcome.coverage.unseen_source == ["app/b.py"]


def test_lockfiles_and_generated_files_are_not_source_to_remind_about(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    env = {"GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@e.x", "GIT_COMMITTER_NAME": "T",
           "GIT_COMMITTER_EMAIL": "t@e.x", "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(tmp_path)}

    def git(*args):
        return subprocess.run(("git", "-C", str(repo), *args), check=True,
                              capture_output=True, env=env, text=True).stdout.strip()

    git("init", "-q", "-b", "main")
    files = {"package-lock.json": "{}\n", "go.sum": "a\n", "api/x.pb.go": "package x\n",
             "ui/__snapshots__/a.snap": "x\n", "src/real.go": "package src\n"}
    for name, body in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(body, encoding="utf-8")
    git("add", "-A"); git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")
    for name in files:
        (repo / name).write_text(files[name] + "changed\n", encoding="utf-8")
    git("add", "-A"); git("commit", "-q", "-m", "head")
    ws = Workspace(root=repo, excludes=(), diff_base=base, diff_head="HEAD")
    assert reviewable_source_paths(ws) == ["src/real.go"]
