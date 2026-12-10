"""Regression tests for Track B evidence root-cause fixes."""
from __future__ import annotations

import io, json, sqlite3, sys, tempfile, unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_train_evidence as rte

S1, S2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
VA = "\nVerdict: APPROVE\n"
FV, RB, RC, JP = "\n## Final Verdict" + VA, "Role: Owner B\\nRelease SHA: ", "Role: Owner C\\nRelease SHA: ", '{"prompt":"'
SS, SC = "session.send", "session.create"


def _p(o: str, s: str, tail: str = "") -> str:
    return f"Role: Owner {o}\nRelease SHA: {s}\n{tail}"


def _db(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path))
    con.executescript("CREATE TABLE chatgpt_jobs(conversation_id,operation,status,arguments_json,result_json);CREATE TABLE chatgpt_conversation_snapshots(conversation_id PRIMARY KEY,messages_json);")
    return con


def _lookup(sha: str, extras: Any) -> Any:
    with tempfile.TemporaryDirectory() as td:
        db, pr = Path(td) / "w.sqlite3", _p("B", sha, "Audit.\n")
        rep = f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: {S1}\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified module diff and CI evidence.\n"
        con = _db(db)
        con.executemany("INSERT INTO chatgpt_jobs VALUES(?,?,?,?,?)", [
            (S1, SC, "succeeded", "{}", "{}"),
            (S1, SS, "succeeded", json.dumps({"prompt": pr}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": rte.sha256_text(rep)})),
            *extras,
        ])
        con.execute("INSERT INTO chatgpt_conversation_snapshots VALUES(?,?)", (S1, json.dumps([{"role": "assistant", "content": rep}])))
        con.commit(); con.close()
        err = io.StringIO()
        with redirect_stderr(err):
            return rte.find_verified_owner_session_in_sqlite(db, sha, expected_owner="B", expected_prompt_sha256=rte.sha256_text(pr)), err.getvalue()


class TestP01VerdictScoping(unittest.TestCase):
    def test_benign_pass(self) -> None:
        for body in (
            "## 维度\n**4. 门禁 — 有条件通过**",
            "## Hist\n> cannot approve / do not merge / 暂不合入 / 不予批准\n`cannot approve` fixed; 有条件通过.",
            "## Findings\nThe parser rejects tampered SHA256 inputs.\nCross-PR DoS is prohibited.",
            "## 审查\n非法输入会被拒绝。\n无不通过项，无需修改。",
        ):
            with self.subTest(b=body[:16]): self.assertTrue(rte.parse_strict_final_verdict(body + FV)[0])

    def test_hard_veto_fails_closed(self) -> None:
        for ph in (
            "cannot approve; do not merge.", "Approval is revoked.", "不能批准，暂不合入。",
            "Approval is conditional.", "Approval is\nconditional.", "有条件批准。",
            "> do not merge\n\nstill cannot approve.", "would not approve", "wouldn't approve",
            "not approving", "我不批准", "Request changes", "Changes requested", "拒绝合入",
            "can't approve", "can’t approve", "refuse to approve", "won't approve",
        ):
            with self.subTest(ph=ph): self.assertFalse(rte.parse_strict_final_verdict(f"## Findings\n{ph}\n{FV}")[0])

    def test_verdict_block_conflicts_fail_closed(self) -> None:
        rv, cv = "## R\nOK.\n## Final Verdict\n", "## 审\nOK.\n## 最终裁决\n"
        for t in (
            rv + "Approval is conditional." + VA, cv + "有条件通过。" + VA,
            rv + "I reject this PR." + VA, rv + "PR remains blocked." + VA,
            cv + "本轮否决，不通过，需修改。" + VA,
            rv + "Verdict: APPROVE\n### Caveats\nApproval is revoked.",
            "## S\n结论：有条件通过" + FV, "## S\n结论：不通过，需修改" + FV, "## I\nVerdict: REJECT" + FV,
            "## S\nDecision: APPROVE\nconditional approval pending fixes.",
            "## S\nConclusion: approval remains conditional,\ndespite checks." + FV, "I reject this PR." + VA,
        ):
            with self.subTest(t=t[:20]): self.assertFalse(rte.parse_strict_final_verdict(t)[0])


class TestP03SqliteLookup(unittest.TestCase):
    def test_unrelated_corrupt_skipped(self) -> None:
        sha, oth = "c" * 40, "e" * 40
        safe = [(S2, SS, "succeeded", a, "{}") for a in (
            None, "", b"", b"\xff\xfe", "{bad", '{"prompt":"Other"}',
            f"{JP}{RC}{sha}", f"{JP}{RB}{oth}",
        )] + [(S2, SC, "failed", '{"repo":"o/r"', "{}")]
        found, err = _lookup(sha, safe)
        self.assertEqual(found.session_id if found else None, S1)
        self.assertIn("corrupt/non-dict arguments_json", err)
        self.assertIsNone(_lookup(sha, [(S2, SS, "failed", json.dumps({"prompt": _p("B", sha, "Audit.\n")}), "{}")])[0])
        for unattributed_target in (f"{{bad {sha}", f"{{bad {sha[:8]}", f"{{bad {sha[:8].upper()}", json.dumps([sha]), json.dumps([sha[:7]])):
            with self.subTest(blk=unattributed_target[:24]):
                self.assertIsNone(_lookup(sha, [(S2, SS, "succeeded", unattributed_target, "{}")])[0])

    def test_corrupt_same_owner_and_unicode_fail_closed(self) -> None:
        sha, e, f, esc = "a" * 40, "e" * 40, "f" * 40, "".join(r"\u0061" for _ in range(40))
        u = r'{"\u006fwner":"B","prompt":"Release SHA: '
        self.assertTrue(rte._corrupt_row_blocks_owner(u + sha, "B", sha))
        self.assertTrue(rte._corrupt_row_blocks_owner(u + sha[:8], "B", sha))
        self.assertFalse(rte._corrupt_row_blocks_owner(u + sha, "C", sha))
        for p in (
            f"{JP}{RB}{sha}", b"\xff\xfeRole: Owner B\n" + sha.encode(),
            f"{JP}Role: Owner B\\n{RC}{sha}", f"{JP}Role: Owner C\\n{RB}{sha}",
            f"{JP}{RB}{sha[:8]}", JP + "owner:B\\nRelease SHA: trunc",
            f'{{"owner":"B","release_sha":"{sha}"', f"{{'owner':'B','release_sha':'{sha}'",
            f'{JP}\\"owner\\":\\"B\\"\\nRelease SHA: {sha}', f'{{"owner":"{sha}"',
            f"{JP}{RB}{e}\\nRelease SHA: {f}", f"{JP}{RB}{e}\\ncommit {sha[:7]}",
            f"{JP}Role: Owner B\\nUnbound {e}", u + esc,
        ):
            with self.subTest(p=repr(p)[:20]): self.assertIsNone(_lookup(sha, [(S2, SS, "failed", p, "{}")])[0])
        self.assertIsNone(_lookup(sha, [(S2, SC, "failed", f"{JP}{RB}{sha}\\nTrunc", "{}")])[0])

    def test_valid_json_owner_scoping_no_cross_owner_dos(self) -> None:
        sha, oth = "b" * 40, "e" * 40
        j = lambda x: json.dumps(x if isinstance(x, dict) else {"prompt": x})
        for op, a in (
            (SS, _p("C", sha, "Owner B ok.")), (SS, {"owner": "C", "prompt": f"Release SHA: {sha}\nOwner B ok."}),
            (SS, _p("C", sha[:8])), (SC, _p("C", sha)), (SS, _p("B", oth)), (SC, _p("B", oth)),
        ):
            with self.subTest(ok=a): self.assertIsNotNone(_lookup(sha, [(S2, op, "failed", j(a), "{}")])[0])
        for op, a in (
            (SS, _p("B", sha[:8])), (SS, _p("B", sha[:12])), (SS, f"Role: Owner B\n{_p('C', sha)}"),
            (SS, f"Role: Owner B\n{_p('C', sha[:8])}"), (SS, _p("B", sha, "Tampered\n")),
            (SC, _p("B", sha)), (SC, {"provider": None, "prompt": _p("B", sha[:7])}),
            (SC, {"provider": "chatgpt", "prompt": _p("B", sha)}), (SS, {"owner": "B", "prompt": f"Release SHA: {sha[:8]}"}),
        ):
            with self.subTest(blk=a): self.assertIsNone(_lookup(sha, [(S2, op, "succeeded", j(a), "{}")])[0])


class TestP04SnapshotContract(unittest.TestCase):
    def test_snapshot_primary_tamper_and_blob(self) -> None:
        h, repo = "d" * 40, "o/r"
        p1, p2, r1, r2 = f"Review {repo} PR #99 {h}", f"Audit {repo} PR #99 {h}", "R1." + FV, "R2." + FV
        h1, h2 = rte.sha256_text(r1), rte.sha256_text(r2)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "w.sqlite3"; con = _db(db)
            for sid, pr, rep, rsha in ((S1, p1, r1, h1), (S2, p2, r2, h2)):
                con.executemany("INSERT INTO chatgpt_jobs VALUES(?,?,'succeeded',?,?)", [(sid, SC, "{}", "{}"), (sid, SS, json.dumps({"prompt": pr}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": rsha}))])
                con.execute("INSERT INTO chatgpt_conversation_snapshots VALUES(?,?)", (sid, json.dumps([{"role": "assistant", "content": rep}])))
            con.commit()
            m = rte.render_review_evidence_marker({"head_sha": h, "worker_session": "gemini-w01", "reviewer_1": S1, "reviewer_2": S2, "verdict": "APPROVE_2X", "reviewer_1_prompt_sha256": rte.sha256_text(p1), "reviewer_2_prompt_sha256": rte.sha256_text(p2), "reviewer_1_reply_sha256": h1, "reviewer_2_reply_sha256": h2, "reviewer_1_reply": r1, "reviewer_2_reply": r2})
            err = io.StringIO()
            with redirect_stderr(err):
                ok, reason = rte.verify_review_evidence([m], h, session_verifier=rte.make_sqlite_session_verifier(db, repo=repo), pr_number=99, repo=repo, min_schema_version=rte.EVIDENCE_SCHEMA_V2)
            self.assertTrue(ok, reason); self.assertEqual(err.getvalue(), "")
            con.executemany("UPDATE chatgpt_conversation_snapshots SET messages_json=? WHERE conversation_id=?", [(json.dumps([{"role": "assistant", "content": "BAD" + FV}]), S1), (b"\xff\xfe{bad", S2)])
            con.commit(); con.close()
            rv = lambda r, s, sh, ev: rte._resolve_verified_raw_reply(db_path=db, role=r, sid=s, expected_sha256=sh, res_obj={}, evidence=ev)
            self.assertIsNone(rv("reviewer_1", S1, h1, {})[0]); self.assertEqual(rv("reviewer_2", S2, h2, {"reviewer_2_reply": r2}), (r2, "inline_evidence")); self.assertIsNone(rv("reviewer_2", S2, h2, {})[0])


class TestPassiveRejectionAndNeutralStats(unittest.TestCase):
    def test_passive_rejection_and_recommendation_outcome_kv_fail_closed(self) -> None:
        for phrase in (
            "This PR is rejected.", "The PR was rejected.", "The proposed change is rejected.",
            "The release should be rejected.", "Rejected by the reviewer.",
            "I reject this PR.", "Recommendation: REJECT", "Outcome: REJECT",
        ):
            ok, _ = rte.parse_strict_final_verdict(f"## Review Findings\n\n{phrase}\n\n## Final Verdict\n\nVerdict: APPROVE\n")
            self.assertFalse(ok, phrase)
        for ok_reply in (
            "## Review Findings\nRejected PRs: none.\nChanges requested: none.\n\n## Final Verdict\nVerdict: APPROVE\n",
            "## Final Verdict\nRejected PRs: 0\nChanges requested: 0\nFinal Verdict: APPROVE\n",
        ):
            ok, reason = rte.parse_strict_final_verdict(ok_reply)
            self.assertTrue(ok, reason)

    def test_gemini_create_plus_send_hybrid_rejected(self) -> None:
        sha = "f" * 40
        prompt = _p("B", sha)
        reply = f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: {S2}\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified module diff and CI evidence.\n"
        rsha = rte.sha256_text(reply)
        parsed, reason = rte.ra.parse_owner_approval(reply, expected_owner="B", expected_sha=sha, expected_session_id=S2, require_expected_session_id=True)
        self.assertIsNotNone(parsed, reason)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "w.sqlite3"
            con = _db(db)
            con.executemany("INSERT INTO chatgpt_jobs VALUES(?,?,'succeeded',?,?)", [
                (S2, SC, json.dumps({"provider": "gemini", "prompt": prompt}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": rsha})),
                (S2, SS, json.dumps({"prompt": prompt}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": rsha})),
            ])
            con.commit()
            con.close()
            ok, err = rte.verify_owner_session_in_sqlite(db, S2, sha, expected_owner="B", expected_approval=parsed, comment_body=reply)
            self.assertFalse(ok)
            self.assertIn("gemini provider must be single-turn", err)


if __name__ == "__main__":
    unittest.main()
