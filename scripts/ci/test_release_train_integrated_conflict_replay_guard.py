import io
import contextlib
from pathlib import Path
import scripts.ci.release_train_promotion_entry as pe


class _FakeGH:
    def __init__(self, *, support_add_label: bool = True, use_add_pr_label: bool = False):
        self.labels: list[tuple[int, str]] = []
        self.comments: list[tuple[int, str]] = []
        self.ejected: list[tuple[int, str]] = []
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


def test_owner_reject_cascade_never_labels_even_on_repeated_hits(tmp_path: Path):
    gh = _FakeGH(support_add_label=True)
    state_file = tmp_path / "state.json"
    for _ in range(3):
        pe._eject_integrated_pr(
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
    pe._eject_integrated_pr(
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
        pe._eject_integrated_pr(
            gh, 4081, "release/2026-12-14",
            raw, f"prepare: {raw}", stage="prepare",
            main_sha="b" * 40,
            conflict_state_path=state_file,
        )
    assert gh.labels == [(4081, "needs-owner-triage"), (4081, "needs-owner-triage")]
    assert len(gh.comments) == 1
    assert "needs-owner-triage" in gh.comments[0][1]
    assert "b" * 40 in gh.comments[0][1]
    assert gh.ejected == []


def test_new_main_sha_resets_conflict_count(tmp_path: Path):
    gh = _FakeGH(support_add_label=True)
    state_file = tmp_path / "state.json"
    raw = "merge_back_conflict_with_release_branch: conflict in crates/a.rs"
    pe._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}", stage="prepare",
        main_sha="1" * 40, conflict_state_path=state_file,
    )
    assert gh.labels == []
    pe._eject_integrated_pr(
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
            pe._eject_integrated_pr(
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
    assert pe._default_conflict_state_path(explicit, lock_file=tmp_path / "t.lock") == explicit

    # 2. AIMBA_RELEASE_TRAIN_STATE_DIR takes precedence over AIMBA_STATE_DIR and lock_file
    rt_dir = tmp_path / "rt_state"
    aimba_dir = tmp_path / "aimba_state"
    monkeypatch.setenv("AIMBA_RELEASE_TRAIN_STATE_DIR", str(rt_dir))
    monkeypatch.setenv("AIMBA_STATE_DIR", str(aimba_dir))
    assert pe._default_conflict_state_path(lock_file=tmp_path / "t.lock") == rt_dir / pe._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME

    # 3. AIMBA_STATE_DIR is used when AIMBA_RELEASE_TRAIN_STATE_DIR is unset
    monkeypatch.delenv("AIMBA_RELEASE_TRAIN_STATE_DIR", raising=False)
    assert pe._default_conflict_state_path(lock_file=tmp_path / "t.lock") == aimba_dir / pe._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME

    # 4. lock_file parent directory is used when neither env var is set
    monkeypatch.delenv("AIMBA_STATE_DIR", raising=False)
    lock_dir = tmp_path / "lock_dir"
    assert pe._default_conflict_state_path(lock_file=lock_dir / "release-train.lock") == lock_dir / pe._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME

    # 5. Persistent /var/lib/aimba-release-train fallback (never /var/tmp) when no env var or lock_file
    default_path = pe._default_conflict_state_path()
    assert default_path == Path("/var/lib/aimba-release-train") / pe._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME


def test_eject_integrated_pr_derives_state_from_lock_file_without_env(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("AIMBA_RELEASE_TRAIN_STATE_DIR", raising=False)
    monkeypatch.delenv("AIMBA_STATE_DIR", raising=False)
    lock_file = tmp_path / "state" / "release-train.lock"
    gh = _FakeGH(support_add_label=True, use_add_pr_label=True)
    raw = "merge_back_conflict_with_release_branch: conflict in crates/a.rs"

    pe._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="d" * 40, lock_file=lock_file,
    )
    assert gh.labels == []
    assert (lock_file.parent / pe._DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME).is_file()

    pe._eject_integrated_pr(
        gh, 3918, "release/2026-12-14", raw, f"prepare: {raw}",
        stage="prepare", main_sha="d" * 40, lock_file=lock_file,
    )
    assert gh.labels == [(3918, "needs-owner-triage")]
    assert len(gh.comments) == 1
