import io
import contextlib
import json
import subprocess
import sys
from types import SimpleNamespace
from pathlib import Path
import pytest

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import scripts.ci._release_train_integrated_conflict_guard as icg
import scripts.ci.release_train_promotion_entry as pe
from scripts.ci._release_train_integration_sync import eject_replay_failures
from scripts.ci.release_train_git_utils import replay_verified_commits
from scripts.ci._release_train_turbo_helpers import classify_retry_outcome_impl


class _FakeGH:
    def __init__(self, *, support_add_label: bool = True, use_add_pr_label: bool = False):
        self.labels: list[tuple[int, str]] = []
        self.comments: list[tuple[int, str]] = []
        self.ejected: list[tuple[int, str]] = []
        self.ejected_flags: list[bool] = []
        if support_add_label:
            if use_add_pr_label:
                self.add_pr_label = self._record_label
            else:
                self.add_label = self._record_label

    def _record_label(self, pr_number: int, label: str) -> None:
        self.labels.append((pr_number, label))

    def comment_pr(self, pr_number: int, body: str) -> None:
        self.comments.append((pr_number, body))

    def eject_pr(self, pr_number: int, reason: str, *, is_integrated: bool = False) -> None:
        self.ejected.append((pr_number, reason))
        self.ejected_flags.append(is_integrated)


def test_owner_reject_cascade_never_labels_even_on_repeated_hits(tmp_path: Path):
    gh = _FakeGH(support_add_label=True)
    state_file = tmp_path / "state.json"
    for _ in range(3):
        icg._eject_integrated_pr(
            gh, 3918, "release/2026-12-14",
            "merge_back_conflict_with_release_branch: cascade",
            "owner_reject_cascade: merge_back_conflict_with_release_branch: cascade",
            stage="owner_reject_cascade",
            main_sha="a" * 40,
            conflict_state_path=state_file,
        )
    assert gh.labels == []
    assert gh.comments == []
    assert gh.ejected == []


def test_first_merge_back_conflict_defers_without_label(tmp_path: Path):
    gh = _FakeGH(support_add_label=True)
    state_file = tmp_path / "state.json"
    icg._eject_integrated_pr(
        gh, 3918, "release/2026-12-14",
        "merge_back_conflict_with_release_branch: conflict in crates/a.rs",
        "prepare: merge_back_conflict_with_release_branch: conflict in crates/a.rs",
        stage="prepare",
        main_sha="a" * 40,
        conflict_state_path=state_file,
    )
    assert gh.labels == []
    assert gh.comments == []
    assert gh.ejected == []


def test_second_consecutive_conflict_same_main_sha_escalates_and_comments_idempotently(tmp_path: Path):
    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    state_file = tmp_path / "state.json"
    raw = "merge_back_conflict_with_release_branch: conflict in crates/a.rs"
    for _ in range(3):
        icg._eject_integrated_pr(
            gh, 4081, "release/2026-12-14",
            raw, f"prepare: {raw}", stage="prepare",
            main_sha="b" * 40,
            conflict_state_path=state_file,
        )
    assert gh.labels == [(4081, "needs-owner-triage")]
    assert len(gh.comments) == 1
    assert "needs-owner-triage" in gh.comments[0][1]
    assert "b" * 40 in gh.comments[0][1]
    assert gh.ejected == []


def test_new_main_sha_resets_conflict_count(tmp_path: Path):
    gh = _FakeGH(support_add_label=True)
    state_file = tmp_path / "state.json"
    raw = "merge_back_conflict_with_release_branch: conflict in crates/a.rs"
    icg._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}", stage="prepare",
        main_sha="1" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == []
    icg._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}", stage="prepare",
        main_sha="2" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == []
    assert gh.comments == []


def test_legacy_stub_without_add_label_degrades_safely_with_warning(tmp_path: Path):
    gh = _FakeGH(support_add_label=False)
    state_file = tmp_path / "state.json"
    raw = "merge_back_conflict_with_release_branch: conflict in crates/b.rs"
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        for _ in range(2):
            icg._eject_integrated_pr(
                gh, 4081, "release/2026-12-14", raw, f"prepare: {raw}", stage="prepare",
                main_sha="c" * 40, conflict_state_path=state_file,
            )
    stderr_out = buf.getvalue()
    assert "WARNING: gh client lacks add_pr_label/add_label" in stderr_out
    assert gh.labels == []
    assert len(gh.comments) == 1


def test_default_conflict_state_path_precedence_and_persistent_fallback(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("AIMBA_RELEASE_TRAIN_STATE_DIR", raising=False)
    monkeypatch.delenv("AIMBA_STATE_DIR", raising=False)

    # 1. Explicit conflict_state_path always wins
    explicit = tmp_path / "explicit.json"
    assert icg._default_conflict_state_path(explicit, lock_file=tmp_path / "t.lock") == explicit

    # 2. AIMBA_RELEASE_TRAIN_STATE_DIR takes precedence over AIMBA_STATE_DIR and lock_file
    rt_dir = tmp_path / "rt_state"
    aimba_dir = tmp_path / "aimba_state"
    monkeypatch.setenv("AIMBA_RELEASE_TRAIN_STATE_DIR", str(rt_dir))
    monkeypatch.setenv("AIMBA_STATE_DIR", str(aimba_dir))
    assert icg._default_conflict_state_path(lock_file=tmp_path / "t.lock") == rt_dir / icg._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME

    # 3. AIMBA_STATE_DIR is used when AIMBA_RELEASE_TRAIN_STATE_DIR is unset
    monkeypatch.delenv("AIMBA_RELEASE_TRAIN_STATE_DIR", raising=False)
    assert icg._default_conflict_state_path(lock_file=tmp_path / "t.lock") == aimba_dir / icg._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME

    # 4. lock_file parent directory is used when neither env var is set
    monkeypatch.delenv("AIMBA_STATE_DIR", raising=False)
    lock_dir = tmp_path / "lock_dir"
    assert icg._default_conflict_state_path(lock_file=lock_dir / "release-train.lock") == lock_dir / icg._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME

    # 5. Persistent /var/lib/aimba-release-train fallback (never /var/tmp) when no env var or lock_file
    default_path = icg._default_conflict_state_path()
    assert default_path == Path("/var/lib/aimba-release-train") / icg._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME


def test_eject_integrated_pr_derives_state_from_lock_file_without_env(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("AIMBA_RELEASE_TRAIN_STATE_DIR", raising=False)
    monkeypatch.delenv("AIMBA_STATE_DIR", raising=False)
    lock_file = tmp_path / "state" / "release-train.lock"
    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    raw = "merge_back_conflict_with_release_branch: conflict in crates/a.rs"

    icg._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="d" * 40, lock_file=lock_file,
    )
    assert gh.labels == []
    assert (lock_file.parent / icg._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME).is_file()

    icg._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="d" * 40, lock_file=lock_file,
    )
    assert gh.labels == [(3918, "needs-owner-triage")]
    assert len(gh.comments) == 1


def test_conflict_escalation_threshold_env_bounded_and_fail_closed(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", "3")
    assert icg._resolve_integrated_conflict_escalation_threshold() == 3

    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    state_file = tmp_path / "state.json"
    raw = "merge_back_conflict_with_release_branch: conflict in crates/x.rs"
    for _ in range(2):
        icg._eject_integrated_pr(
            gh, 4155, "release/2026-12-14", raw, f"prepare: {raw}",
            stage="prepare", main_sha="e" * 40, conflict_state_path=state_file,
        )
    assert gh.labels == []
    icg._eject_integrated_pr(
        gh, 4155, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="e" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == [(4155, "needs-owner-triage")]
    assert len(gh.comments) == 1

    for bad_val in ("0", "-1", "21", "not-an-int"):
        monkeypatch.setenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", bad_val)
        with pytest.raises(ValueError, match="AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD"):
            icg._resolve_integrated_conflict_escalation_threshold()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def test_phase0_real_git_repo_e2e_eject_replay_failures_escalates_needs_owner_triage(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("AIMBA_RELEASE_TRAIN_STATE_DIR", raising=False)
    monkeypatch.delenv("AIMBA_STATE_DIR", raising=False)
    monkeypatch.delenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", raising=False)

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "checkout", "-b", "main")
    (repo / "shared.txt").write_text("v0\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "base")
    main_sha = _git(repo, "rev-parse", "HEAD")

    # Create release/2026-12-14 with PR #3918 followed by a later commit modifying shared.txt
    _git(repo, "checkout", "-b", "release/2026-12-14", main_sha)
    (repo / "shared.txt").write_text("pr-3918\n", encoding="utf-8")
    _git(repo, "commit", "-am", "feat: pr 3918 (#3918)")
    c_3918 = _git(repo, "rev-parse", "HEAD")
    (repo / "shared.txt").write_text("later-integrated\n", encoding="utf-8")
    _git(repo, "commit", "-am", "feat: later commit (#4199)")
    release_sha = _git(repo, "rev-parse", "HEAD")

    lock_file = tmp_path / "state" / "release-train.lock"
    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    run_git = lambda args: subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)

    # Cycle 1 on main_sha: replay_verified_commits marks merge_back_conflict_with_release_branch (transient=True)
    _git(repo, "checkout", "-B", "release-staging/2026-12-14", main_sha)
    replayed_1, ejected_1 = replay_verified_commits(
        [{"commit": {"sha": c_3918}, "pr_number": 3918}], run_git, convergence_ref=release_sha,
    )
    assert replayed_1 == []
    assert len(ejected_1) == 1
    assert ejected_1[0]["transient"] is True
    assert "merge_back_conflict_with_release_branch" in ejected_1[0]["reason"]

    eject_replay_failures(gh, ejected_1, "release/2026-12-14", main_sha=main_sha, lock_file=lock_file)
    assert gh.labels == []
    assert gh.comments == []
    assert gh.ejected == []
    assert (lock_file.parent / icg._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME).is_file()

    # Cycle 2 on same main_sha: must escalate to needs-owner-triage instead of looping infinitely
    _git(repo, "checkout", "-B", "release-staging/2026-12-14", main_sha)
    replayed_2, ejected_2 = replay_verified_commits(
        [{"commit": {"sha": c_3918}, "pr_number": 3918}], run_git, convergence_ref=release_sha,
    )
    assert replayed_2 == []
    eject_replay_failures(gh, ejected_2, "release/2026-12-14", main_sha=main_sha, lock_file=lock_file)
    assert gh.labels == [(3918, "needs-owner-triage")]
    assert len(gh.comments) == 1
    assert main_sha in gh.comments[0][1]
    assert gh.ejected == []

    # New main_sha resets conflict counter; missing-ancestor transient still defers without label
    _git(repo, "checkout", "main")
    (repo / "unrelated.txt").write_text("hotfix\n", encoding="utf-8")
    _git(repo, "add", "unrelated.txt")
    _git(repo, "commit", "-m", "main hotfix")
    new_main_sha = _git(repo, "rev-parse", "HEAD")
    eject_replay_failures(
        gh,
        ejected_2 + [{"number": 4167, "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True}],
        "release/2026-12-14",
        main_sha=new_main_sha,
        lock_file=lock_file,
    )
    assert gh.labels == [(3918, "needs-owner-triage")]
    assert gh.ejected == []


def test_phase0_null_pr_main_hotfix_conflict_unblocks_and_ejects_attesting_pr(tmp_path: Path):
    repo = tmp_path / "repo_null_attested"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "checkout", "-b", "main")
    (repo / "workflow.yml").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "workflow.yml")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Branch release/2026-12-14 before main hotfix: direct commit + attested PR #4187 + unrelated PR #4188
    _git(repo, "checkout", "-b", "release/2026-12-14", base_sha)
    (repo / "workflow.yml").write_text("direct-change\n", encoding="utf-8")
    _git(repo, "commit", "-am", "chore: direct workflow push")
    direct_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "unrelated.txt").write_text("ok\n", encoding="utf-8")
    _git(repo, "add", "unrelated.txt")
    _git(repo, "commit", "-m", "feat: unrelated (#4188)")
    c_4188 = _git(repo, "rev-parse", "HEAD")

    # Main hotfix modifies workflow.yml differently -> cherry-pick of direct_sha conflicts
    _git(repo, "checkout", "main")
    (repo / "workflow.yml").write_text("main-hotfix\n", encoding="utf-8")
    _git(repo, "commit", "-am", "fix: hotfix workflow (#4193)")
    hotfix_main_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-B", "release-staging/2026-12-14", hotfix_main_sha)
    run_git = lambda args: subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)

    # 1) Retroactively attested commit (pr_number=None, attested_by_pr=4187)
    replayed, ejected = replay_verified_commits(
        [
            {"commit": {"sha": direct_sha}, "pr_number": None, "attested_by_pr": 4187},
            {"commit": {"sha": c_4188}, "pr_number": 4188},
        ],
        run_git,
    )
    assert [item["pr_number"] for item in replayed] == [4188]
    assert len(ejected) == 1
    assert ejected[0]["number"] is None
    assert ejected[0]["commit"] == direct_sha
    assert ejected[0]["reason"] == "cherry_pick_conflict_after_main_hotfix"
    assert ejected[0]["transient"] is True
    assert ejected[0]["attested_by_pr"] == 4187

    gh = _FakeGH()
    eject_replay_failures(gh, ejected, "release/2026-12-14", main_sha=hotfix_main_sha)
    assert len(gh.ejected) == 1
    assert gh.ejected[0][0] == 4187
    assert gh.ejected_flags == [True]
    assert "cherry_pick_conflict_after_main_hotfix" in gh.ejected[0][1]
    assert direct_sha[:12] in gh.ejected[0][1]

    rc_no_partial = classify_retry_outcome_impl(
        status="blocked", promoted=False, partial_batch=False, ejected=ejected,
        blocking_reason="#None: cherry_pick_conflict_after_main_hotfix",
    )
    assert rc_no_partial == ("blocked_transient", 120, "transient_replay_blocked")
    # Issue #324: promoted=False with only transient ejections must back off even when partial_batch=True.
    rc_partial = classify_retry_outcome_impl(
        status="blocked", promoted=False, partial_batch=True, ejected=ejected,
        blocking_reason="#None: cherry_pick_conflict_after_main_hotfix",
    )
    assert rc_partial == ("blocked_transient", 120, "transient_replay_blocked")

    # 2) Unassociated direct commit (pr_number=None, no attested_by_pr) must warn + defer transiently
    _git(repo, "checkout", "-B", "release-staging/2026-12-14", hotfix_main_sha)
    replayed_u, ejected_u = replay_verified_commits(
        [{"commit": {"sha": direct_sha}, "pr_number": None}],
        run_git,
    )
    assert replayed_u == []
    assert len(ejected_u) == 1
    assert ejected_u[0] == {
        "number": None,
        "commit": direct_sha,
        "reason": "cherry_pick_conflict_after_main_hotfix",
        "transient": True,
    }
    gh_u = _FakeGH()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        eject_replay_failures(gh_u, ejected_u, "release/2026-12-14", main_sha=hotfix_main_sha)
    assert gh_u.ejected == []
    assert direct_sha[:12] in stderr_buf.getvalue()
    assert classify_retry_outcome_impl(
        status="blocked", promoted=False, partial_batch=False, ejected=ejected_u,
        blocking_reason="#None: cherry_pick_conflict_after_main_hotfix",
    ) == ("blocked_transient", 120, "transient_replay_blocked")

    # 3) PR-backed commit (pr_number=4190) hitting main hotfix conflict remains non-transient & permanent
    _git(repo, "checkout", "release/2026-12-14")
    (repo / "workflow.yml").write_text("pr-4190-change\n", encoding="utf-8")
    _git(repo, "commit", "-am", "feat: pr 4190 (#4190)")
    c_4190 = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-B", "release-staging/2026-12-14", hotfix_main_sha)
    _rep_pr, ej_pr = replay_verified_commits([{"commit": {"sha": c_4190}, "pr_number": 4190}], run_git)
    assert len(ej_pr) == 1
    assert "transient" not in ej_pr[0]
    gh_pr = _FakeGH()
    eject_replay_failures(gh_pr, ej_pr, "release/2026-12-14", main_sha=hotfix_main_sha)
    assert len(gh_pr.ejected) == 1
    assert gh_pr.ejected[0][0] == 4190
    assert classify_retry_outcome_impl(
        status="blocked", promoted=False, partial_batch=False, ejected=ej_pr,
        blocking_reason="#4190: cherry_pick_conflict_after_main_hotfix",
    ) == ("blocked_permanent", 120, "ejected_prs")


def test_replay_verified_commits_skips_ejected_attested_bare_commit_only(tmp_path: Path):
    repo = tmp_path / "repo-ejected-skip"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "shared.txt").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "base")
    main_sha = _git(repo, "rev-parse", "HEAD")

    # Diverge main on shared.txt so bare commits would conflict if replayed
    (repo / "shared.txt").write_text("main-hotfix\n", encoding="utf-8")
    _git(repo, "commit", "-am", "hotfix: main")
    hotfix_main = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "release/2026-12-15", main_sha)
    (repo / "shared.txt").write_text("ejected-bare\n", encoding="utf-8")
    _git(repo, "commit", "-am", "chore: ejected attested bare")
    ejected_bare_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "active_bare.txt").write_text("active-bare\n", encoding="utf-8")
    _git(repo, "add", "active_bare.txt")
    _git(repo, "commit", "-m", "chore: active attested bare")
    active_bare_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "good.txt").write_text("good\n", encoding="utf-8")
    _git(repo, "add", "good.txt")
    _git(repo, "commit", "-m", "feat: good pr (#4190)")
    good_sha = _git(repo, "rev-parse", "HEAD")

    def run_git(args):
        return subprocess.run(["git", *args], cwd=repo, text=True, capture_output=True)

    _git(repo, "checkout", "-B", "release-staging/2026-12-15", hotfix_main)
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        replayed, ejected = replay_verified_commits(
            [
                {"commit": {"sha": ejected_bare_sha}, "pr_number": None, "attested_by_pr": 4187},
                {"commit": {"sha": active_bare_sha}, "pr_number": None, "attested_by_pr": 4188},
                {"commit": {"sha": good_sha}, "pr_number": 4190},
            ],
            run_git,
            ejected_pr_numbers={4187},
        )
    assert [item["pr_number"] for item in replayed] == [None, 4190]
    assert [item["commit"]["sha"] for item in replayed] == [active_bare_sha, good_sha]
    assert ejected == []
    assert ejected_bare_sha[:12] in stderr_buf.getvalue()

    # Unassociated bare commit (no attested_by_pr) is still NOT skipped and hits conflict
    _git(repo, "checkout", "release/2026-12-15")
    (repo / "shared.txt").write_text("unassoc-conflict\n", encoding="utf-8")
    _git(repo, "commit", "-am", "chore: unassoc bare")
    unassoc_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-B", "release-staging/2026-12-15", hotfix_main)
    replayed2, ejected2 = replay_verified_commits(
        [{"commit": {"sha": unassoc_sha}, "pr_number": None}],
        run_git,
        ejected_pr_numbers={4187},
    )
    assert replayed2 == []
    assert len(ejected2) == 1
    assert ejected2[0]["commit"] == unassoc_sha
    assert ejected2[0]["reason"] == "cherry_pick_conflict_after_main_hotfix"


class _FaultInjectingGH(_FakeGH):
    def __init__(self, *, fail_label_times: int = 0, fail_comment_times: int = 0):
        super().__init__(support_add_label=True, use_add_pr_label=False)
        self.fail_label_times = fail_label_times
        self.fail_comment_times = fail_comment_times

    def _record_label(self, pr_number: int, label: str) -> None:
        if self.fail_label_times > 0:
            self.fail_label_times -= 1
            raise RuntimeError("transient add_label timeout")
        super()._record_label(pr_number, label)

    def comment_pr(self, pr_number: int, body: str) -> None:
        if self.fail_comment_times > 0:
            self.fail_comment_times -= 1
            raise TimeoutError("transient comment_pr timeout")
        super().comment_pr(pr_number, body)


def test_fault_injection_comment_pr_exception_recovers_on_replay_without_duplicate_label(
    monkeypatch, tmp_path: Path,
):
    monkeypatch.delenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", raising=False)
    state_file = tmp_path / "state.json"
    gh = _FaultInjectingGH(fail_comment_times=1)
    raw = "merge_back_conflict_with_release_branch: conflict in crates/fault.rs"

    # Hit 1: deferred
    icg._eject_integrated_pr(
        gh, 5001, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="f" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == []
    assert gh.comments == []

    # Hit 2: add_label succeeds, comment_pr throws TimeoutError -> comment_posted stays False
    icg._eject_integrated_pr(
        gh, 5001, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="f" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == [(5001, "needs-owner-triage")]
    assert gh.comments == []
    persisted = json.loads(state_file.read_text(encoding="utf-8"))["5001"]
    assert persisted["label_applied"] is True
    assert persisted["comment_posted"] is False
    assert persisted["escalated"] is False

    # Hit 3: replay recovers comment_pr without repeating add_label
    icg._eject_integrated_pr(
        gh, 5001, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="f" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == [(5001, "needs-owner-triage")]
    assert len(gh.comments) == 1
    persisted = json.loads(state_file.read_text(encoding="utf-8"))["5001"]
    assert persisted["label_applied"] is True
    assert persisted["comment_posted"] is True
    assert persisted["escalated"] is True


def test_fault_injection_add_label_exception_recovers_on_replay_without_duplicate_comment(
    monkeypatch, tmp_path: Path,
):
    monkeypatch.delenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", raising=False)
    state_file = tmp_path / "state.json"
    gh = _FaultInjectingGH(fail_label_times=1)
    raw = "merge_back_conflict_with_release_branch: conflict in crates/fault2.rs"

    # Hit 1: deferred
    icg._eject_integrated_pr(
        gh, 5002, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="1" * 40, conflict_state_path=state_file,
    )
    # Hit 2: add_label throws RuntimeError, comment_pr succeeds -> label_applied stays False
    icg._eject_integrated_pr(
        gh, 5002, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="1" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == []
    assert len(gh.comments) == 1
    persisted = json.loads(state_file.read_text(encoding="utf-8"))["5002"]
    assert persisted["label_applied"] is False
    assert persisted["comment_posted"] is True
    assert persisted["escalated"] is False
    assert "label application failed and will be retried" in gh.comments[0][1]
    assert "Added `needs-owner-triage`" not in gh.comments[0][1]

    # Hit 3: replay recovers add_label without repeating comment_pr
    icg._eject_integrated_pr(
        gh, 5002, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="1" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == [(5002, "needs-owner-triage")]
    assert len(gh.comments) == 1
    persisted = json.loads(state_file.read_text(encoding="utf-8"))["5002"]
    assert persisted["label_applied"] is True
    assert persisted["comment_posted"] is True
    assert persisted["escalated"] is True


def test_legacy_escalated_state_without_per_action_flags_recovers_missing_actions(
    monkeypatch, tmp_path: Path,
):
    monkeypatch.delenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", raising=False)
    state_file = tmp_path / "state.json"
    raw = "merge_back_conflict_with_release_branch: conflict in crates/legacy.rs"
    fp = icg._conflict_detail_fingerprint(raw)
    state_file.write_text(
        json.dumps({"5003": {"main_sha": "2" * 40, "fingerprint": fp, "count": 2, "escalated": True}}),
        encoding="utf-8",
    )
    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    icg._eject_integrated_pr(
        gh, 5003, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="2" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == [(5003, "needs-owner-triage")]
    assert len(gh.comments) == 1
    persisted = json.loads(state_file.read_text(encoding="utf-8"))["5003"]
    assert persisted["label_applied"] is True
    assert persisted["comment_posted"] is True
    assert persisted["escalated"] is True

    # Subsequent replay does not duplicate either action
    icg._eject_integrated_pr(
        gh, 5003, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="2" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == [(5003, "needs-owner-triage")]
    assert len(gh.comments) == 1


def test_ack_write_failure_logs_warning_without_crashing(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", raising=False)
    state_file = tmp_path / "state.json"
    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    raw = "merge_back_conflict_with_release_branch: conflict in crates/ack.rs"

    icg._eject_integrated_pr(
        gh, 5004, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="3" * 40, conflict_state_path=state_file,
    )

    def _fail_ack(*args, **kwargs):
        raise OSError("disk full during ack")

    monkeypatch.setattr(icg, "_mark_integrated_conflict_escalation", _fail_ack)
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        icg._eject_integrated_pr(
            gh, 5004, "release/2026-12-14", raw, f"prepare: {raw}",
            stage="prepare", main_sha="3" * 40, conflict_state_path=state_file,
        )
    assert "WARNING: failed to persist escalation ack for PR #5004" in buf.getvalue()
    assert gh.labels == [(5004, "needs-owner-triage")]
    assert len(gh.comments) == 1


def test_batch_entries_validate_escalation_threshold_before_any_pr_mutation(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD", "invalid")
    gh = _FakeGH()
    state_file = tmp_path / "state.json"

    # 1. eject_replay_failures must fail before ejecting earlier non-conflict PR #101
    with pytest.raises(ValueError, match="AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD"):
        eject_replay_failures(
            gh,
            [
                {"number": 101, "reason": "cherry_pick_conflict_after_main_hotfix"},
                {"number": 102, "reason": "merge_back_conflict_with_release_branch: conflict"},
            ],
            "release/2026-12-14",
            main_sha="a" * 40,
            conflict_state_path=state_file,
        )
    assert gh.ejected == []

    # 2. _process_ejected_items must fail before ejecting earlier surviving PR #201
    ejected_out = []
    with pytest.raises(ValueError, match="AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD"):
        pe._process_ejected_items(
            gh,
            [
                SimpleNamespace(pr_number=201, stage="prepare", reason="ci_failed"),
                SimpleNamespace(pr_number=202, stage="prepare", reason="merge_back_conflict_with_release_branch: x"),
            ],
            today_branch="release/2026-12-14",
            surviving_nums={201},
            integrated_nums={202},
            ejected=ejected_out,
            main_sha="a" * 40,
            conflict_state_path=state_file,
        )
    assert gh.ejected == []
    assert ejected_out == []


def test_promotion_entry_no_longer_reexports_redundant_conflict_guard_symbols():
    for sym in (
        "INTEGRATED_CONFLICT_ESCALATION_THRESHOLD",
        "NEEDS_OWNER_TRIAGE_LABEL",
        "_DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME",
        "_DEFAULT_PERSISTENT_STATE_DIR",
        "_conflict_detail_fingerprint",
        "_default_conflict_state_path",
        "_escalate_repeated_integrated_conflict",
        "_invoke_integrated_eject",
        "_record_integrated_conflict_hit",
    ):
        assert not hasattr(pe, sym), f"Unexpected redundant re-export on promotion_entry: {sym}"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
