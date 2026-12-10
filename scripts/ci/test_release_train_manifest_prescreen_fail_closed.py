"""Fail-Closed regression tests for manifest base-pointer prescreen and git helpers."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ci.release_train_owner_rejection as rtor
from scripts.ci.release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _init_repo(root: Path) -> tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "init")
    return repo, _git(repo, "rev-parse", "HEAD")


def _completed(rc: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["git"], returncode=rc, stdout=stdout, stderr=stderr)


class TestManifestPrescreenFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo, self.main_sha = _init_repo(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _add_manifest_commit(self, rel_dir: str, content: str, msg: str) -> str:
        mpath = self.repo / "14-ai-development/work-items" / rel_dir / "manifest.yaml"
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_text(content, encoding="utf-8")
        _git(self.repo, "add", str(mpath))
        _git(self.repo, "commit", "-q", "-m", msg)
        return _git(self.repo, "rev-parse", "HEAD")

    def test_is_shallow_or_partial_repo_fails_closed_on_git_errors(self) -> None:
        with mock.patch.object(rtor, "_run_git", return_value=_completed(128, stderr="fatal: not a git repo")):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*is-shallow-repository"):
                rtor._is_shallow_or_partial_repo(str(self.repo))

        # config --get returning rc=2 (invalid config) MUST fail closed
        def fake_partial_err(_cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["rev-parse", "--is-shallow-repository"]:
                return _completed(0, stdout="false\n")
            if args[:2] == ["config", "--get"]:
                return _completed(2, stderr="fatal: bad config line")
            return _completed(1)

        with mock.patch.object(rtor, "_run_git", side_effect=fake_partial_err):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*extensions.partialClone"):
                rtor._is_shallow_or_partial_repo(str(self.repo))

        # config --get-regexp returning rc=2 MUST fail closed
        def fake_promisor_err(_cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["rev-parse", "--is-shallow-repository"]:
                return _completed(0, stdout="false\n")
            if args[:2] == ["config", "--get"]:
                return _completed(1)
            return _completed(2, stderr="fatal: bad config file")

        with mock.patch.object(rtor, "_run_git", side_effect=fake_promisor_err):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*promisor"):
                rtor._is_shallow_or_partial_repo(str(self.repo))

    def test_find_violations_fails_closed_on_real_shallow_clone(self) -> None:
        (self.repo / "extra.txt").write_text("two\n", encoding="utf-8")
        _git(self.repo, "add", "extra.txt")
        _git(self.repo, "commit", "-q", "-m", "second")
        shallow_dir = self.root / "shallow-clone"
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", str(shallow_dir)],
            check=True,
        )
        shallow_head = _git(shallow_dir, "rev-parse", "HEAD")
        self.assertTrue(rtor._is_shallow_or_partial_repo(str(shallow_dir)))
        with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*shallow/partial"):
            rtor._find_manifest_base_pointer_violations(str(shallow_dir), shallow_head)

    def test_diff_tree_errors_fail_closed_in_manifest_and_path_scanners(self) -> None:
        with mock.patch.object(rtor, "_run_git", return_value=_completed(128, stderr="fatal: bad object")):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*diff-tree"):
                rtor._collect_touched_manifest_paths(str(self.repo), [self.main_sha])
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*diff-tree"):
                rtor._commits_touch_paths(str(self.repo), [self.main_sha], {"README.md"})

    def test_find_violations_fails_closed_on_ls_tree_show_yaml_cat_file_and_merge_base_errors(self) -> None:
        mrel = "14-ai-development/work-items/AID-2027-001/manifest.yaml"
        head_sha = self._add_manifest_commit(
            "AID-2027-001",
            f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {self.main_sha}\n",
            "feat: valid manifest (#101)",
        )
        real_run_git = rtor._run_git

        # 1) ls-tree error -> Fail-Closed
        def fail_ls_tree(cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            if "ls-tree" in args:
                return _completed(128, stderr="fatal: corrupt tree")
            return real_run_git(cwd, args)

        with mock.patch.object(rtor, "_run_git", side_effect=fail_ls_tree):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*ls-tree"):
                rtor._find_manifest_base_pointer_violations(str(self.repo), head_sha, target_manifests={mrel})

        # 2) git show error -> Fail-Closed
        def fail_show(cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            if args and args[0] == "show":
                return _completed(128, stderr="fatal: missing blob")
            return real_run_git(cwd, args)

        with mock.patch.object(rtor, "_run_git", side_effect=fail_show):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*git show"):
                rtor._find_manifest_base_pointer_violations(str(self.repo), head_sha, target_manifests={mrel})

        # 3) YAML parse error -> Fail-Closed
        bad_yaml_sha = self._add_manifest_commit("AID-2027-002", "base_commit_sha: [unterminated\n", "feat: bad yaml")
        with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*parse manifest YAML"):
            rtor._find_manifest_base_pointer_violations(
                str(self.repo),
                bad_yaml_sha,
                target_manifests={"14-ai-development/work-items/AID-2027-002/manifest.yaml"},
            )

        # 4) cat-file missing object stderr -> manifest violation; unknown git error -> Fail-Closed
        for missing_stderr in (
            "fatal: Not a valid object name abc",
            "fatal: git cat-file: could not get object info",
            "fatal: bad file",
        ):
            def cat_missing(cwd: str, args: list[str], err_msg: str = missing_stderr) -> subprocess.CompletedProcess[str]:
                if args[:2] == ["cat-file", "-t"]:
                    return _completed(128, stderr=err_msg)
                return real_run_git(cwd, args)

            with self.subTest(missing_stderr=missing_stderr):
                with mock.patch.object(rtor, "_run_git", side_effect=cat_missing):
                    off = rtor._find_manifest_base_pointer_violations(
                        str(self.repo), head_sha, target_manifests={mrel}
                    )
                    self.assertEqual(off, {mrel})

        def cat_corrupt(cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["cat-file", "-t"]:
                return _completed(128, stderr="fatal: packfile read I/O error")
            return real_run_git(cwd, args)

        with mock.patch.object(rtor, "_run_git", side_effect=cat_corrupt):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*cat-file"):
                rtor._find_manifest_base_pointer_violations(str(self.repo), head_sha, target_manifests={mrel})

        # 5) merge-base rc=128 -> Fail-Closed
        def fail_merge_base(cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
            if args[:2] == ["merge-base", "--is-ancestor"]:
                return _completed(128, stderr="fatal: corrupt commit graph")
            return real_run_git(cwd, args)

        with mock.patch.object(rtor, "_run_git", side_effect=fail_merge_base):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*merge-base"):
                rtor._find_manifest_base_pointer_violations(str(self.repo), head_sha, target_manifests={mrel})

    def test_prescreen_fails_closed_on_unmapped_manifest_no_progress_and_max_passes_exhaustion(self) -> None:
        # Build a non-ancestor side commit
        _git(self.repo, "checkout", "-q", "-b", "side-branch", self.main_sha)
        (self.repo / "side.txt").write_text("side\n", encoding="utf-8")
        _git(self.repo, "add", "side.txt")
        _git(self.repo, "commit", "-q", "-m", "side")
        non_anc = _git(self.repo, "rev-parse", "HEAD")

        _git(self.repo, "checkout", "-q", "-b", "release/test", self.main_sha)
        sha1 = self._add_manifest_commit(
            "AID-2027-501",
            f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {non_anc}\n",
            "feat: bad manifest 501 (#501)",
        )
        sha2 = self._add_manifest_commit(
            "AID-2027-502",
            f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {self.main_sha}\n",
            "feat: good manifest 502 (#502)",
        )
        c1 = PromotionCandidate(sha=sha1, pr_number=501, head_sha=sha1, comments=[], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=502, head_sha=sha2, comments=[], is_open_pr=False)

        # 1) Unmapped offending manifest -> raises Fail-Closed instead of returning surviving
        with mock.patch.object(
            rtor,
            "_find_manifest_base_pointer_violations",
            return_value={"14-ai-development/work-items/AID-UNMAPPED/manifest.yaml"},
        ):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*unmapped manifests"):
                rtor.prescreen_manifest_base_pointers(
                    [c1, c2],
                    base_sha=self.main_sha,
                    staging_branch="release-staging/test-unmapped",
                    repo_dir=str(self.repo),
                    resolve_candidate_commits=_resolve_candidate_commit_shas,
                )

        # 2) newly_added empty (no isolation progress) -> raises Fail-Closed
        with mock.patch.object(rtor, "expand_rejected_prs_for_atomic_bundles", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*no newly isolatable PRs"):
                rtor.prescreen_manifest_base_pointers(
                    [c1, c2],
                    base_sha=self.main_sha,
                    staging_branch="release-staging/test-noprog",
                    repo_dir=str(self.repo),
                    resolve_candidate_commits=_resolve_candidate_commit_shas,
                )

        # 3) max_passes=1 exhausts before surviving PR #502 can be re-verified -> raises Fail-Closed
        with self.assertRaisesRegex(RuntimeError, "Fail-Closed:.*max_passes"):
            rtor.prescreen_manifest_base_pointers(
                [c1, c2],
                base_sha=self.main_sha,
                staging_branch="release-staging/test-max-passes",
                repo_dir=str(self.repo),
                resolve_candidate_commits=_resolve_candidate_commit_shas,
                max_passes=1,
            )

    def test_lazy_yaml_import_when_no_manifests_touched(self) -> None:
        _git(self.repo, "checkout", "-q", "-b", "release/no-manifest", self.main_sha)
        (self.repo / "plain.txt").write_text("hello\n", encoding="utf-8")
        _git(self.repo, "add", "plain.txt")
        _git(self.repo, "commit", "-q", "-m", "feat: plain (#601)")
        sha601 = _git(self.repo, "rev-parse", "HEAD")

        script = (
            "import sys; sys.modules['yaml'] = None; "
            "sys.path.insert(0, 'scripts/ci'); "
            "import release_train_owner_rejection as rtor; "
            "from release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas; "
            f"c = PromotionCandidate(sha={sha601!r}, pr_number=601, head_sha={sha601!r}, comments=[], is_open_pr=False); "
            f"surv, iso = rtor.prescreen_manifest_base_pointers([c], base_sha={self.main_sha!r}, "
            f"staging_branch='release-staging/no-yaml', repo_dir={str(self.repo)!r}, "
            "resolve_candidate_commits=_resolve_candidate_commit_shas); "
            "assert [x.pr_number for x in surv] == [601] and iso == []; "
            f"assert rtor._find_manifest_base_pointer_violations({str(self.repo)!r}, {sha601!r}, target_manifests=set()) == set()"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"Lazy yaml guard failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
