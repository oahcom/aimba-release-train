"""Track B evidence root-cause regression tests."""
import io, json, sqlite3, sys, tempfile, unittest
from contextlib import redirect_stderr
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_train_evidence as rte

S1, S2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
VA, SS, SC, OK, FL = "\nVerdict: APPROVE\n", "session.send", "session.create", "succeeded", "failed"
FV, RB, RC, JP = "\n## Final Verdict" + VA, "Role: Owner B\\nRelease SHA: ", "Role: Owner C\\nRelease SHA: ", '{"prompt":"'
jd, pf, s256 = json.dumps, rte.parse_strict_final_verdict, rte.sha256_text
_p = lambda o, s, t="": f"Role: Owner {o}\nRelease SHA: {s}\n{t}"
_rep = lambda s, sid: f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {s}\nsession_id: {sid}\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified module diff and CI evidence.\n"
_sn = lambda c: jd([{"role": "assistant", "content": c}])
_cap = lambda h: jd({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h})

def _db(path, jobs, snaps=()):
    con = sqlite3.connect(str(path))
    con.executescript("CREATE TABLE chatgpt_jobs(conversation_id,operation,status,arguments_json,result_json);CREATE TABLE chatgpt_conversation_snapshots(conversation_id PRIMARY KEY,messages_json);")
    con.executemany("INSERT INTO chatgpt_jobs VALUES(?,?,?,?,?)", jobs)
    con.executemany("INSERT INTO chatgpt_conversation_snapshots VALUES(?,?)", snaps)
    con.commit(); return con

def _lookup(sha, extras):
    with tempfile.TemporaryDirectory() as td:
        db, pr, rep = Path(td) / "w.sqlite3", _p("B", sha, "Audit.\n"), _rep(sha, S1)
        _db(db, [(S1, SC, OK, "{}", "{}"), (S1, SS, OK, jd({"prompt": pr}), _cap(s256(rep))), *extras], [(S1, _sn(rep))]).close()
        err = io.StringIO()
        with redirect_stderr(err): return rte.find_verified_owner_session_in_sqlite(db, sha, expected_owner="B", expected_prompt_sha256=s256(pr)), err.getvalue()

_lk = lambda sha, op, st, a: _lookup(sha, [(S2, op, st, a, "{}")])[0]

class TestTrackBRootCauses(unittest.TestCase):
    def test_p01_verdict_scoping(self):
        T, F = self.assertTrue, self.assertFalse
        for b in ("## 维度\n**4. 门禁 — 有条件通过**", "## Hist\n> cannot approve / do not merge / 暂不合入 / 不予批准\n`cannot approve` fixed; 有条件通过.", "## Findings\nThe parser rejects tampered SHA256 inputs.\nCross-PR DoS is prohibited.", "## 审查\n非法输入会被拒绝。\n无不通过项，无需修改。", "## Review Findings\nRejected PRs: none.\nChanges requested: none.\n" + FV, "## Final Verdict\nRejected PRs: 0\nChanges requested: 0\nFinal Verdict: APPROVE\n"): T(pf(b if "Verdict:" in b else b + FV)[0])
        a, r, ap = "Approval is ", " rejected.", " approve"
        for ph in ("cannot approve; do not merge.", a + "revoked.", "不能批准，暂不合入。", a + "conditional.", "Approval is\nconditional.", "有条件批准。", "> do not merge\n\nstill cannot approve.", "would not" + ap, "wouldn't" + ap, "not approving", "我不批准", "Request changes", "Changes requested", "拒绝合入", "can't" + ap, "can’t" + ap, "refuse to" + ap, "won't" + ap, "This PR is" + r, "The PR was" + r, "The proposed change is" + r, "The release should be" + r, "Rejected by the reviewer.", "I reject this PR.", "Recommendation: REJECT", "Outcome: REJECT"): F(pf(f"## Findings\n{ph}\n{FV}")[0], ph)
        rv, cv = "## R\nOK.\n## Final Verdict\n", "## 审\nOK.\n## 最终裁决\n"
        for t in (rv + "Approval is conditional." + VA, cv + "有条件通过。" + VA, rv + "I reject this PR." + VA, rv + "PR remains blocked." + VA, cv + "本轮否决，不通过，需修改。" + VA, rv + "Verdict: APPROVE\n### Caveats\nApproval is revoked.", "## S\n结论：有条件通过" + FV, "## S\n结论：不通过，需修改" + FV, "## I\nVerdict: REJECT" + FV, "## S\nDecision: APPROVE\nconditional approval pending fixes.", "## S\nConclusion: approval remains conditional,\ndespite checks." + FV, "I reject this PR." + VA): F(pf(t)[0])

    def test_p03_sqlite_lookup(self):
        N, NN = self.assertIsNone, self.assertIsNotNone
        c40, e40, a40, f40, b40 = "c" * 40, "e" * 40, "a" * 40, "f" * 40, "b" * 40
        fnd, err = _lookup(c40, [(S2, SS, OK, a, "{}") for a in (None, "", b"", b"\xff\xfe", "{bad", '{"prompt":"Other"}', f"{JP}{RC}{c40}", f"{JP}{RB}{e40}")] + [(S2, SC, FL, '{"repo":"o/r"', "{}")])
        self.assertEqual(fnd.session_id if fnd else None, S1); self.assertIn("corrupt/non-dict arguments_json", err)
        N(_lk(c40, SS, FL, jd({"prompt": _p("B", c40, "Audit.\n")})))
        for ut in (f"{{bad {c40}", f"{{bad {c40[:8]}", f"{{bad {c40[:8].upper()}", jd([c40]), jd([c40[:7]])): N(_lk(c40, SS, OK, ut))
        u, jb, cb = r'{"\u006fwner":"B","prompt":"Release SHA: ', JP + RB, rte._corrupt_row_blocks_owner
        self.assertTrue(cb(u + a40, "B", a40)); self.assertTrue(cb(u + a40[:8], "B", a40)); self.assertFalse(cb(u + a40, "C", a40))
        for op, p in [*((SS, x) for x in (jb + a40, b"\xff\xfeRole: Owner B\n" + a40.encode(), f"{JP}Role: Owner B\\n{RC}{a40}", f"{JP}Role: Owner C\\n{RB}{a40}", jb + a40[:8], JP + "owner:B\\nRelease SHA: trunc", f'{{"owner":"B","release_sha":"{a40}"', f"{{'owner':'B','release_sha':'{a40}'", f'{JP}\\"owner\\":\\"B\\"\\nRelease SHA: {a40}', f'{{"owner":"{a40}"', f"{jb}{e40}\\nRelease SHA: {f40}", f"{jb}{e40}\\ncommit {a40[:7]}", f"{JP}Role: Owner B\\nUnbound {e40}", u + r"\u0061" * 40)), (SC, f"{jb}{a40}\\nTrunc")]: N(_lk(a40, op, FL, p))
        j = lambda x: jd(x if isinstance(x, dict) else {"prompt": x})
        for op, a in ((SS, _p("C", b40, "Owner B ok.")), (SS, {"owner": "C", "prompt": f"Release SHA: {b40}\nOwner B ok."}), (SS, _p("C", b40[:8])), (SC, _p("C", b40)), (SS, _p("B", e40)), (SC, _p("B", e40))): NN(_lk(b40, op, FL, j(a)))
        for op, a in ((SS, _p("B", b40[:8])), (SS, _p("B", b40[:12])), (SS, f"Role: Owner B\n{_p('C', b40)}"), (SS, f"Role: Owner B\n{_p('C', b40[:8])}"), (SS, _p("B", b40, "Tampered\n")), (SC, _p("B", b40)), (SC, {"provider": None, "prompt": _p("B", b40[:7])}), (SC, {"provider": "chatgpt", "prompt": _p("B", b40)}), (SS, {"owner": "B", "prompt": f"Release SHA: {b40[:8]}"}), (SC, {"owner": "B", "release_sha": b40, "prompt": "ping"}), (SC, {"owner": "B", "release_sha": b40, "prompt": ""})): N(_lk(b40, op, OK, j(a)))
        pr, rep = _p("B", f40), _rep(f40, S2)
        parsed, rsn = rte.ra.parse_owner_approval(rep, expected_owner="B", expected_sha=f40, expected_session_id=S2, require_expected_session_id=True)
        NN(parsed, rsn)
        for ca, cr in ((jd({"provider": "gemini", "prompt": pr}), _cap(s256(rep))), (jd({"prompt": pr}), jd({"provider": "gemini", "reply_state": "captured", "receipt_durable": True, "reply_sha256": s256(rep)})), (b"\xff\xfe{bad", jd({"provider": "gemini"}))):
            with tempfile.TemporaryDirectory() as td:
                db = Path(td) / "w.sqlite3"
                _db(db, [(S2, SC, OK, ca, cr), (S2, SS, OK, jd({"prompt": pr}), _cap(s256(rep)))]).close()
                ok, err = rte.verify_owner_session_in_sqlite(db, S2, f40, expected_owner="B", expected_approval=parsed, comment_body=rep)
                self.assertFalse(ok); self.assertIn("gemini provider must be single-turn", err)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "w.sqlite3"
            _db(db, [(S2, SC, OK, b"\xff\xfe{bad", "{}")]).close()
            ok, err = rte.verify_owner_session_in_sqlite(db, S2, f40, expected_owner="B", expected_approval=parsed, comment_body=rep)
            self.assertFalse(ok); self.assertIn("cold-start session.send", err)

    def test_p04_snapshot(self):
        h, repo = "d" * 40, "o/r"
        p1, p2, r1, r2 = f"Review {repo} PR #99 {h}", f"Audit {repo} PR #99 {h}", "R1." + FV, "R2." + FV
        h1, h2 = s256(r1), s256(r2)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "w.sqlite3"
            con = _db(db, [r for s, pr, sh in ((S1, p1, h1), (S2, p2, h2)) for r in ((s, SC, OK, "{}", "{}"), (s, SS, OK, jd({"prompt": pr}), _cap(sh)))], [(S1, _sn(r1)), (S2, _sn(r2))])
            ev = {"head_sha": h, "worker_session": "gemini-w01", "reviewer_1": S1, "reviewer_2": S2, "verdict": "APPROVE_2X", **{f"reviewer_{i}_{k}": v for i, p, r, s in ((1, p1, r1, h1), (2, p2, r2, h2)) for k, v in (("prompt_sha256", s256(p)), ("reply_sha256", s), ("reply", r))}}
            m, err = rte.render_review_evidence_marker(ev), io.StringIO()
            with redirect_stderr(err): ok, rsn = rte.verify_review_evidence([m], h, session_verifier=rte.make_sqlite_session_verifier(db, repo=repo), pr_number=99, repo=repo, min_schema_version=rte.EVIDENCE_SCHEMA_V2)
            self.assertTrue(ok, rsn); self.assertEqual(err.getvalue(), "")
            con.executemany("UPDATE chatgpt_conversation_snapshots SET messages_json=? WHERE conversation_id=?", [(_sn("BAD" + FV), S1), (b"\xff\xfe{bad", S2)]); con.commit(); con.close()
            rv = lambda r, s, sh, e: rte._resolve_verified_raw_reply(db_path=db, role=r, sid=s, expected_sha256=sh, res_obj={}, evidence=e)
            self.assertIsNone(rv("reviewer_1", S1, h1, {})[0]); self.assertEqual(rv("reviewer_2", S2, h2, {"reviewer_2_reply": r2}), (r2, "inline_evidence")); self.assertIsNone(rv("reviewer_2", S2, h2, {})[0])

if __name__ == "__main__": unittest.main()
