import io, json, pathlib, sqlite3, sys, tempfile, unittest
from contextlib import redirect_stderr
Path = pathlib.Path
sys.path.insert(0, str(Path(__file__).parent))
import release_train_evidence as rte
S1, S2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
RO, RS, OW, PV, GM, PM = "Role: Owner ", "Release SHA: ", "owner", "provider", "gemini", "prompt"
VD, AP, RJ, FVH, SN, CJ, RSH = "Verdict: ", "APPROVE", "REJECT", "Final Verdict", "chatgpt_conversation_snapshots", "chatgpt_jobs", "release_sha"
VA, SS, SC, OK, FL = f"\n{VD}{AP}\n", "session.send", "session.create", "succeeded", "failed"
FV, RB, RC, JP = f"\n## {FVH}{VA}", f"{RO}B\\n{RS}", f"{RO}C\\n{RS}", '{"prompt":"'
jd, pf, s256 = json.dumps, rte.parse_strict_final_verdict, rte.sha256_text
_pr = lambda x: jd({PM: x})
_p = lambda o, s, t="": f"{RO}{o}\n{RS}{s}\n{t}"
_pb, _pc = lambda s, t="": _p("B", s, t), lambda s, t="": _p("C", s, t)
_rep = lambda s, sid: f"AIMBA_RELEASE_APPROVAL:\n{OW}: B\n{RSH}: {s}\nsession_id: {sid}\nverdict: {AP}\nrejected_prs: none\nsummary: Verified module diff and CI evidence.\n"
_sn = lambda c: jd([{"role": "assistant", "content": c}])
_cap = lambda h, **kw: jd({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h, **kw})
def _db(path, jobs, snaps=()):
 con = sqlite3.connect(str(path))
 con.executescript(f"CREATE TABLE {CJ}(conversation_id,operation,status,arguments_json,result_json);CREATE TABLE {SN}(conversation_id PRIMARY KEY,messages_json);")
 con.executemany(f"INSERT INTO {CJ} VALUES(?,?,?,?,?)", jobs)
 con.executemany(f"INSERT INTO {SN} VALUES(?,?)", snaps)
 con.commit(); return con
def _lookup(sha, extras):
 with tempfile.TemporaryDirectory() as td:
  db, pr, rep = Path(td) / "w.db", _pb(sha, "Audit.\n"), _rep(sha, S1)
  _db(db, [(S1, SC, OK, "{}", "{}"), (S1, SS, OK, _pr(pr), _cap(s256(rep))), *extras], [(S1, _sn(rep))]).close()
  err = io.StringIO()
  with redirect_stderr(err): return rte.find_verified_owner_session_in_sqlite(db, sha, expected_owner="B", expected_prompt_sha256=s256(pr)), err.getvalue()
_lk = lambda sha, op, st, a: _lookup(sha, [(S2, op, st, a, "{}")])[0]
class TestTrackBRootCauses(unittest.TestCase):
 def test_p01_verdict_scoping(self):
  T, F = self.assertTrue, self.assertFalse
  FN = "## Findings\n"
  cn, dm, yt, bt, cd = "cannot approve", "do not merge", "有条件通过", "不通过，需修改", "conditional"
  rj, cr = "Rejected PRs: ", "Changes requested: "
  for b in f"## 维度\n**4. 门禁 — {yt}**|## Hist\n> {cn} / {dm} / 暂不合入 / 不予批准\n`{cn}` fixed; {yt}.|{FN}The parser rejects tampered SHA256 inputs.\nCross-PR DoS is prohibited.|## 审查\n非法输入会被拒绝。\n无不通过项，无需修改。|## Review Findings\n{rj}none.\n{cr}none.\nNo approval blockers found.\n{FV}|## {FVH}\n{rj}0\n{cr}0\n{FVH}: {AP}\n".split("|"): T(pf(b if VD in b else b + FV)[0])
  a, r, ap, th = "Approval is ", " rejected.", " approve", "The "
  for ph in f"{cn}; {dm}.|{a}revoked.|不能批准，暂不合入。|{a}{cd}.|Approval is\n{cd}.|有条件批准。|> {dm}\n\nstill {cn}.|would not{ap}|wouldn't{ap}|not approving|我不批准|Request changes|Changes requested|拒绝合入|can't{ap}|can’t{ap}|refuse to{ap}|won't{ap}|This PR is{r}|{th}PR was{r}|PR was{r}|Release has been{r}|Change is{r}|{th}proposed change is{r}|{th}release should be{r}|Rejected by the reviewer.|I reject this PR.|Recommendation: {RJ}|Outcome: {RJ}|Recommendation: Not recommended for approval|Not recommended\nfor approval|not recommended for merge|不建议批准|不建议通过|No approval is granted.|No approval\nis granted.|No approval.|Approval is not granted.|Approval is\nnot granted.|Approval not granted.|Approval has not been granted.|Approval isn't granted.|Approval wasn't granted.|Approval hasn't been granted.|Approval won't be granted.|Approval cannot be granted.|Approval is denied.|Approval was rejected.|Approval is withheld.|Withholding approval.|Denying approval.".split("|"): F(pf(f"{FN}{ph}\n{FV}")[0], ph)
  rv, cv, ir = f"## R\nOK.\n## {FVH}\n", "## 审\nOK.\n## 最终裁决\n", "I reject this PR."
  for t in f"{rv}{a}{cd}.{VA}|{cv}{yt}。{VA}|{rv}{ir}{VA}|{rv}PR remains blocked.{VA}|{cv}本轮否决，{bt}。{VA}|{rv}{VD}{AP}\n### Caveats\n{a}revoked.|## S\n结论：{yt}{FV}|## S\n结论：{bt}{FV}|## I\n{VD}{RJ}{FV}|## S\nDecision: {AP}\n{cd} approval pending fixes.|## S\nConclusion: approval remains {cd},\ndespite checks.{FV}|{ir}{VA}".split("|"): F(pf(t)[0])
 def test_p03_sqlite_lookup(self):
  N, NN, E, I, T, F = self.assertIsNone, self.assertIsNotNone, self.assertEqual, self.assertIn, self.assertTrue, self.assertFalse
  a40, b40, c40, e40, f40 = (x * 40 for x in "abcef")
  fnd, err = _lookup(c40, [(S2, SS, OK, a, "{}") for a in (None, "", b"", b"\xff\xfe", "{bad", _pr("Other"), f"{JP}{RC}{c40}", f"{JP}{RB}{e40}")] + [(S2, SC, FL, '{"repo":"o/r"', "{}")])
  E(fnd.session_id if fnd else None, S1); I("corrupt/non-dict arguments_json", err)
  N(_lk(c40, SS, FL, _pr(_pb(c40, "Audit.\n"))))
  for ut in (f"{{bad {c40}", f"{{bad {c40[:8]}", f"{{bad {c40[:8].upper()}", jd([c40]), jd([c40[:7]])): N(_lk(c40, SS, OK, ut))
  u, jb, cb = f'{{"\\u006fwner":"B","{PM}":"{RS}', JP + RB, rte._crbo
  T(cb(u + a40, "B", a40)); T(cb(u + a40[:8], "B", a40)); F(cb(u + a40, "C", a40))
  ow_s = f'{{"{OW}":"B","{RSH}":"'
  NN(_lk(a40, SS, FL, f'{ow_s}{e40}"'))
  for x in (jb + a40, f"\xff\xfe{RO}B\n".encode("latin1") + a40.encode(), f"{JP}{RO}B\\n{RC}{a40}", f"{JP}{RO}C\\n{RB}{a40}", jb + a40[:8], f"{JP}{OW}:B\\n{RS}trunc", f'{ow_s}{a40}"', f'{ow_s}{e40[:8]}', f"{{'{OW}':'B','{RSH}':'{a40}'", f'{JP}\\"{OW}\\":\\"B\\"\\n{RS}{a40}', f'{{"{OW}":"{a40}"', f"{jb}{e40}\\n{RS}{f40}", f"{jb}{e40}\\ncommit {a40[:7]}", f"{JP}{RO}B\\nUnbound {e40}", u + r"\u0061" * 40): N(_lk(a40, SS, FL, x))
  N(_lk(a40, SC, FL, f"{jb}{a40}\\nTrunc"))
  j = lambda x: jd(x if isinstance(x, dict) else {PM: x})
  L = lambda op, st, a: _lk(b40, op, st, j(a))
  for op, a in ((SS, _pc(b40, "Owner B ok.")), (SS, {OW: "C", PM: f"{RS}{b40}\nOwner B ok."}), (SS, _pc(b40[:8])), (SC, _pc(b40)), (SS, _pb(e40)), (SC, _pb(e40))): NN(L(op, FL, a))
  for op, a in ((SS, _pb(b40[:8])), (SS, _pb(b40[:12])), (SS, f"{RO}B\n{_pc(b40)}"), (SS, f"{RO}B\n{_pc(b40[:8])}"), (SS, _pb(b40, "Tampered\n")), (SC, _pb(b40)), (SC, {PV: None, PM: _pb(b40[:7])}), (SC, {PV: "chatgpt", PM: _pb(b40)}), (SS, {OW: "B", PM: f"{RS}{b40[:8]}"}), (SC, {OW: "B", RSH: b40, PM: "ping"}), (SC, {OW: "B", RSH: b40, PM: ""})): N(L(op, OK, a))
  pr, rep = _pb(f40), _rep(f40, S2)
  parsed, rsn = rte.ra.parse_owner_approval(rep, expected_owner="B", expected_sha=f40, expected_session_id=S2, require_expected_session_id=True)
  NN(parsed, rsn)
  def _vfy(rows, exp):
   with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "w.db"; _db(db, rows).close()
    ok, err = rte.verify_owner_session_in_sqlite(db, S2, f40, expected_owner="B", expected_approval=parsed, comment_body=rep)
    F(ok); I(exp, err)
  gp, pr_j, cp = {PV: GM}, _pr(pr), _cap(s256(rep))
  for ca, cr in ((jd({**gp, PM: pr}), cp), (pr_j, _cap(s256(rep), **gp))): _vfy([(S2, SC, OK, ca, cr), (S2, SS, OK, pr_j, cp)], "gemini provider must be single-turn")
  for ca, cr in ((b"\xff\xfe{bad", jd(gp)), (b"\xff\xfe{bad", "{bad"), ("{bad", "{}"), ("{}", "{bad"), ("[]", "{}")): _vfy([(S2, SC, OK, ca, cr), (S2, SS, OK, pr_j, cp)], "corrupt/non-dict session.create")
  _vfy([(S2, SC, OK, b"\xff\xfe{bad", "{}")], "corrupt/non-dict session.create")
 def test_p04_snapshot(self):
  N, E, T = self.assertIsNone, self.assertEqual, self.assertTrue
  h, repo, r1k, r2k = "d" * 40, "o/r", "reviewer_1", "reviewer_2"
  p1, p2, r1, r2 = f"Review {repo} PR #99 {h}", f"Audit {repo} PR #99 {h}", "R1." + FV, "R2." + FV
  h1, h2 = s256(r1), s256(r2)
  with tempfile.TemporaryDirectory() as td:
   db = Path(td) / "w.db"
   con = _db(db, [r for s, pr, sh in ((S1, p1, h1), (S2, p2, h2)) for r in ((s, SC, OK, "{}", "{}"), (s, SS, OK, _pr(pr), _cap(sh)))], [(S1, _sn(r1)), (S2, _sn(r2))])
   ev = {"head_sha": h, "worker_session": "gemini-w01", r1k: S1, r2k: S2, "verdict": f"{AP}_2X", **{f"reviewer_{i}_{k}": v for i, p, r, s in ((1, p1, r1, h1), (2, p2, r2, h2)) for k, v in (("prompt_sha256", s256(p)), ("reply_sha256", s), ("reply", r))}}
   m, err = rte.render_review_evidence_marker(ev), io.StringIO()
   with redirect_stderr(err): ok, rsn = rte.verify_review_evidence([m], h, session_verifier=rte.make_sqlite_session_verifier(db, repo=repo), pr_number=99, repo=repo, min_schema_version=rte.EVIDENCE_SCHEMA_V2)
   T(ok, rsn); E(err.getvalue(), "")
   con.executemany(f"UPDATE {SN} SET messages_json=? WHERE conversation_id=?", [(_sn("BAD" + FV), S1), (b"\xff\xfe{bad", S2)]); con.commit(); con.close()
   rv = lambda r, s, sh, e: rte._resolve_verified_raw_reply(db_path=db, role=r, sid=s, expected_sha256=sh, res_obj={}, evidence=e)
   N(rv(r1k, S1, h1, {})[0]); E(rv(r2k, S2, h2, {f"{r2k}_reply": r2}), (r2, "inline_evidence")); N(rv(r2k, S2, h2, {})[0])
 def test_p04_snapshot_reuses_caller_connection(self):
  from unittest import mock
  h, repo, r1k, r2k = "e" * 40, "o/r", "reviewer_1", "reviewer_2"
  p1, p2, r1, r2 = f"Review {repo} PR #99 {h}", f"Audit {repo} PR #99 {h}", "R1." + FV, "R2." + FV
  h1, h2 = s256(r1), s256(r2)
  with tempfile.TemporaryDirectory() as td:
   db = Path(td) / "w.db"
   _db(db, [r for s, pr, sh in ((S1, p1, h1), (S2, p2, h2)) for r in ((s, SC, OK, "{}", "{}"), (s, SS, OK, _pr(pr), _cap(sh)))], [(S1, _sn(r1)), (S2, _sn(r2))]).close()
   ev = {"head_sha": h, "worker_session": "gemini-w01", r1k: S1, r2k: S2, "verdict": f"{AP}_2X", **{f"reviewer_{i}_{k}": v for i, p, r, s in ((1, p1, r1, h1), (2, p2, r2, h2)) for k, v in (("prompt_sha256", s256(p)), ("reply_sha256", s), ("reply", r))}}
   m = rte.render_review_evidence_marker(ev)
   real_connect = sqlite3.connect
   with mock.patch("sqlite3.connect", wraps=real_connect) as spy_connect:
    ok, rsn = rte.verify_review_evidence([m], h, session_verifier=rte.make_sqlite_session_verifier(db, repo=repo), pr_number=99, repo=repo, min_schema_version=rte.EVIDENCE_SCHEMA_V2)
   self.assertTrue(ok, rsn)
   self.assertEqual(spy_connect.call_count, 1)
if __name__ == "__main__": unittest.main()
