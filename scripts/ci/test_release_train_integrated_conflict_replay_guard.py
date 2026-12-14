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
