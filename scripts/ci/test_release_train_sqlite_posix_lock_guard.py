"""Static AST guardrail and real-subprocess POSIX fcntl(F_SETLK) regression tests.

Background (oahcom/chatgpt-session-ops PR #440 -> SIGBUS incident; Refs #320 ART-PR1):
On Linux/POSIX, fcntl(F_SETLK) byte-range locks are bound to (process, inode).
Closing *any* file descriptor pointing to a SQLite database or its -shm/-wal/-journal
sidecars immediately releases ALL POSIX locks held by EVERY SQLite connection in the
same process on that inode. Runtime code under scripts/ci/ must therefore never open
raw file descriptors via os.open/open/io.open/Path.open on SQLite DB or sidecar paths.
"""

from __future__ import annotations

import ast
import errno
import fcntl
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Set, Tuple

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import release_train_receipt_ledger as gr  # noqa: E402

_SQLITE_PATH_TOKENS = (
    ".sqlite",
    ".sqlite3",
    "-shm",
    "-wal",
    "-journal",
)

_SQLITE_EXACT_NAMES = frozenset(
    {
        "db",
        "database",
        "db_file",
        "db_path",
        "r_db",
        "att_db",
        "session_db",
        "shm",
        "wal",
        "journal",
    }
)

_SQLITE_VAR_HINTS = (
    "db_file",
    "db_path",
    "r_db",
    "session_db",
    "receipts_db",
    "attestation_db",
    "database_path",
    "sqlite_path",
    "shm_path",
    "wal_path",
    "journal_path",
    "sidecar",
)

_PATH_WRAPPER_CALLS = frozenset(
    {
        "Path",
        "pathlib.Path",
        "PurePath",
        "PosixPath",
        "str",
        "os.fspath",
        "os.path.abspath",
        "os.path.realpath",
        "os.path.expanduser",
        "os.path.join",
    }
)


def _dotted_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in target.elts:
            out.extend(_target_names(elt))
        return out
    return []


def _is_lock_file_expr(node: ast.AST) -> bool:
    """Return True for explicitly exempt .lock mutex files (never SQLite DBs)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        lowered = node.value.lower()
        return ".lock" in lowered and not any(tok in lowered for tok in _SQLITE_PATH_TOKENS)
    if isinstance(node, ast.Name):
        lowered = node.id.lower()
        return "lock" in lowered and not any(h in lowered for h in _SQLITE_VAR_HINTS)
    if isinstance(node, ast.Attribute):
        lowered = node.attr.lower()
        if "lock" in lowered and not any(h in lowered for h in _SQLITE_VAR_HINTS):
            return True
        return _is_lock_file_expr(node.value)
    if isinstance(node, ast.JoinedStr):
        return any(_is_lock_file_expr(v) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return _is_lock_file_expr(node.value)
    if isinstance(node, ast.Call) and _dotted_name(node.func) in _PATH_WRAPPER_CALLS:
        return any(_is_lock_file_expr(arg) for arg in node.args)
    return False


def _name_suggests_sqlite_path(name: str) -> bool:
    lowered = name.lower()
    if "lock" in lowered:
        return False
    if lowered in _SQLITE_EXACT_NAMES:
        return True
    return any(hint in lowered for hint in _SQLITE_VAR_HINTS)


def _expr_references_sqlite_path(node: ast.AST, tainted: Set[str]) -> bool:
    if _is_lock_file_expr(node):
        return False
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        lowered = node.value.lower()
        return any(tok in lowered for tok in _SQLITE_PATH_TOKENS)
    if isinstance(node, ast.Name):
        return node.id in tainted or _name_suggests_sqlite_path(node.id)
    if isinstance(node, ast.Attribute):
        if node.attr == "parent": return False
        if _name_suggests_sqlite_path(node.attr):
            return True
        if (dotted := _dotted_name(node)) and dotted in tainted:
            return True
        return _expr_references_sqlite_path(node.value, tainted)
    if isinstance(node, ast.JoinedStr):
        return any(_expr_references_sqlite_path(v, tainted) for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return _expr_references_sqlite_path(node.value, tainted)
    if isinstance(node, ast.BinOp):
        return _expr_references_sqlite_path(node.left, tainted) or _expr_references_sqlite_path(
            node.right, tainted
        )
    if isinstance(node, ast.Call):
        func_name = _dotted_name(node.func)
        if func_name in _PATH_WRAPPER_CALLS or func_name.endswith(".with_name") or func_name.endswith(".with_suffix"):
            if isinstance(node.func, ast.Attribute) and _expr_references_sqlite_path(node.func.value, tainted):
                return True
            return any(_expr_references_sqlite_path(arg, tainted) for arg in node.args)
    return False


def _expr_has_o_directory(node: ast.AST, dir_flag_vars: Set[str]) -> bool:
    """Return True if an os.open flags expression includes O_DIRECTORY."""
    if isinstance(node, ast.Constant) and node.value == "O_DIRECTORY":
        return True
    if isinstance(node, ast.Name):
        return node.id == "O_DIRECTORY" or node.id in dir_flag_vars
    if isinstance(node, ast.Attribute):
        return node.attr == "O_DIRECTORY"
    if isinstance(node, ast.BinOp):
        return _expr_has_o_directory(node.left, dir_flag_vars) or _expr_has_o_directory(
            node.right, dir_flag_vars
        )
    if isinstance(node, ast.Call):
        if _dotted_name(node.func) == "getattr" and len(node.args) >= 2:
            return _expr_has_o_directory(node.args[1], dir_flag_vars)
    return False


def _collect_scope_taints(
    scope_node: ast.AST,
    inherited_tainted: Set[str],
    inherited_dir_flags: Set[str],
) -> Tuple[Set[str], Set[str]]:
    param_names: Set[str] = set()
    if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for arg in (
            list(scope_node.args.posonlyargs)
            + list(scope_node.args.args)
            + list(scope_node.args.kwonlyargs)
        ):
            param_names.add(arg.arg)
        if scope_node.args.vararg is not None:
            param_names.add(scope_node.args.vararg.arg)
        if scope_node.args.kwarg is not None:
            param_names.add(scope_node.args.kwarg.arg)

    assigns: List[Tuple[List[str], ast.AST]] = []
    assigned_names: Set[str] = set()

    def _collect_assigns(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.Assign):
                names: List[str] = []
                for t in child.targets:
                    names.extend(_target_names(t))
                assigns.append((names, child.value))
                assigned_names.update(names)
            elif isinstance(child, ast.AnnAssign):
                names = _target_names(child.target)
                assigned_names.update(names)
                if child.value is not None:
                    assigns.append((names, child.value))
            elif isinstance(child, ast.NamedExpr):
                names = _target_names(child.target)
                assigns.append((names, child.value))
                assigned_names.update(names)
            _collect_assigns(child)

    _collect_assigns(scope_node)

    shadowed = param_names | assigned_names
    tainted: Set[str] = set(inherited_tainted) - shadowed
    dir_flag_vars: Set[str] = set(inherited_dir_flags) - shadowed

    for pname in param_names:
        if _name_suggests_sqlite_path(pname):
            tainted.add(pname)

    def _taint_connect_expr(expr: ast.AST) -> None:
        if _is_lock_file_expr(expr):
            return
        if isinstance(expr, ast.Name):
            if "lock" not in expr.id.lower():
                tainted.add(expr.id)
        elif isinstance(expr, ast.Attribute):
            dotted = _dotted_name(expr)
            if expr.attr != "parent" and "lock" not in expr.attr.lower() and dotted:
                tainted.add(dotted)
        elif isinstance(expr, ast.JoinedStr):
            for val in expr.values:
                _taint_connect_expr(val)
        elif isinstance(expr, ast.FormattedValue):
            _taint_connect_expr(expr.value)
        elif isinstance(expr, ast.BinOp):
            _taint_connect_expr(expr.left)
            _taint_connect_expr(expr.right)
        elif isinstance(expr, ast.Call) and _dotted_name(expr.func) in _PATH_WRAPPER_CALLS:
            for sub in expr.args:
                _taint_connect_expr(sub)

    def _collect_sqlite_connect_args(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, ast.Call) and _dotted_name(child.func) in ("sqlite3.connect", "connect"):
                arg = _first_arg_or_kw(child, ("database",))
                if arg is not None:
                    _taint_connect_expr(arg)
            _collect_sqlite_connect_args(child)

    _collect_sqlite_connect_args(scope_node)

    changed = True
    while changed:
        changed = False
        for names, value in assigns:
            if _expr_references_sqlite_path(value, tainted):
                for name in names:
                    if name not in tainted and "lock" not in name.lower():
                        tainted.add(name)
                        changed = True
            if _expr_has_o_directory(value, dir_flag_vars):
                for name in names:
                    if name not in dir_flag_vars:
                        dir_flag_vars.add(name)
                        changed = True
    return tainted, dir_flag_vars


def _first_arg_or_kw(call: ast.Call, kw_names: Tuple[str, ...]) -> ast.AST | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg in kw_names:
            return kw.value
    return None


def _second_arg_or_kw(call: ast.Call, kw_names: Tuple[str, ...]) -> ast.AST | None:
    if len(call.args) >= 2:
        return call.args[1]
    for kw in call.keywords:
        if kw.arg in kw_names:
            return kw.value
    return None


def scan_source_for_sqlite_raw_opens(source: str, filename: str = "<memory>") -> List[str]:
    """Return human-readable violation strings for forbidden raw opens on SQLite paths."""
    tree = ast.parse(source, filename=filename)
    violations: List[str] = []

    def _visit_scope(scope_node: ast.AST, inherited_tainted: Set[str], inherited_dir_flags: Set[str]) -> None:
        tainted, dir_flags = _collect_scope_taints(scope_node, inherited_tainted, inherited_dir_flags)

        def _walk_body(node: ast.AST) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    _visit_scope(child, tainted, dir_flags)
                    continue
                if isinstance(child, ast.Call):
                    _check_call(child, tainted, dir_flags)
                _walk_body(child)

        _walk_body(scope_node)

    def _check_call(call: ast.Call, tainted: Set[str], dir_flags: Set[str]) -> None:
        func_name = _dotted_name(call.func)
        if func_name == "os.open":
            target = _first_arg_or_kw(call, ("path",))
            flags_expr = _second_arg_or_kw(call, ("flags",))
            if flags_expr is not None and _expr_has_o_directory(flags_expr, dir_flags):
                return
            if target is not None and _expr_references_sqlite_path(target, tainted):
                violations.append(f"{filename}:{call.lineno}: forbidden os.open on SQLite path: {ast.unparse(call)}")
            return

        if func_name in ("open", "builtins.open", "io.open", "io.FileIO", "FileIO"):
            target = _first_arg_or_kw(call, ("file",))
            if target is not None and _expr_references_sqlite_path(target, tainted):
                violations.append(
                    f"{filename}:{call.lineno}: forbidden {func_name} on SQLite path: {ast.unparse(call)}"
                )
            return
        if func_name in ("shutil.copy", "shutil.copy2", "shutil.copyfile"):
            if any(t is not None and _expr_references_sqlite_path(t, tainted) for t in (_first_arg_or_kw(call, ("src",)), _second_arg_or_kw(call, ("dst",)))): violations.append(f"{filename}:{call.lineno}:{func_name}:{ast.unparse(call)}")
            return
        if isinstance(call.func, ast.Attribute) and call.func.attr in ("open", "read_bytes", "read_text", "write_bytes", "write_text"):
            m = call.func.attr
            target = _first_arg_or_kw(call, ("self",)) if func_name in (f"Path.{m}", f"pathlib.Path.{m}", f"PosixPath.{m}") else call.func.value
            if target is not None and _expr_references_sqlite_path(target, tainted): violations.append(f"{filename}:{call.lineno}:Path.{m}:{ast.unparse(call)}")

    _visit_scope(tree, set(), set())
    return violations


def _runtime_ci_python_files() -> List[Path]:
    files: List[Path] = []
    for path in sorted(CI_DIR.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        name = path.name
        if (
            name.startswith("test_")
            or name.startswith("_test_")
            or name.endswith("_test_helpers.py")
            or name.endswith("_test_support.py")
            or name == "_test_pr_preflight_receipt_reuse_helpers.py"
        ):
            continue
        files.append(path)
    return files


def _subprocess_try_exclusive_fcntl_lock(file_path: Path, offset: int = 0) -> str:
    """Ask a separate OS process to acquire a non-blocking POSIX fcntl(F_SETLK) write lock."""
    probe = (
        "import errno, fcntl, os, sys\n"
        "p = sys.argv[1]\n"
        "off = int(sys.argv[2])\n"
        "fd = os.open(p, os.O_RDWR)\n"
        "try:\n"
        "    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, off)\n"
        "    print('ACQUIRED')\n"
        "except OSError as exc:\n"
        "    if exc.errno in (errno.EAGAIN, errno.EACCES):\n"
        "        print('BLOCKED')\n"
        "    else:\n"
        "        print(f'ERROR:{exc.errno}')\n"
        "        sys.exit(2)\n"
        "finally:\n"
        "    os.close(fd)\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe, str(file_path), str(offset)],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return res.stdout.strip()


class TestSqlitePosixLockAstGuard(unittest.TestCase):
    def test_no_runtime_ci_script_opens_sqlite_paths_with_raw_fd(self) -> None:
        runtime_files = _runtime_ci_python_files()
        names = {p.name for p in runtime_files}
        self.assertIn("release_train_receipt_ledger.py", names)
        self.assertIn("release_train_evidence.py", names)
        self.assertIn("owner_gate_state.py", names)

        all_violations: List[str] = []
        for path in runtime_files:
            source = path.read_text(encoding="utf-8")
            rel = str(path.relative_to(CI_DIR))
            all_violations.extend(scan_source_for_sqlite_raw_opens(source, filename=rel))

        self.assertEqual(
            all_violations,
            [],
            "Forbidden raw open on SQLite DB/sidecar detected:\n" + "\n".join(all_violations),
        )

    def test_wave1a_three_modules_zero_sqlite_raw_open_violations(self) -> None:
        for mod_name in (
            "release_train_receipt_ledger.py",
            "release_train_evidence.py",
            "publish_review_evidence.py",
        ):
            path = CI_DIR / mod_name
            self.assertTrue(path.is_file(), f"Missing consolidated Wave 1A module: {mod_name}")
            found = scan_source_for_sqlite_raw_opens(path.read_text(encoding="utf-8"), filename=mod_name)
            self.assertEqual(found, [], f"Forbidden SQLite raw open in {mod_name}: {found}")

    def test_open_readonly_sqlite_authorizer_hard_blocks_writes_ddl_pragma_and_attach(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "ro_test.sqlite3"
            other_db = root / "other.sqlite3"
            wcon = sqlite3.connect(str(db_path))
            try:
                wcon.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
                wcon.execute("INSERT INTO items VALUES (1, 'ok')")
                wcon.commit()
            finally:
                wcon.close()

            ro = gr.open_readonly_sqlite(db_path)
            try:
                self.assertEqual(ro.execute("SELECT id, val FROM items").fetchall(), [(1, "ok")])
                self.assertEqual(ro.execute("SELECT lower(val) FROM items").fetchall(), [("ok",)])
                for label, sql in (
                    ("INSERT", "INSERT INTO items VALUES (2, 'bad')"),
                    ("UPDATE", "UPDATE items SET val = 'bad' WHERE id = 1"),
                    ("DELETE", "DELETE FROM items WHERE id = 1"),
                    ("CREATE TABLE", "CREATE TABLE evil (x INT)"),
                    ("PRAGMA", "PRAGMA journal_mode"),
                    ("ATTACH", f"ATTACH DATABASE '{other_db}' AS other"),
                ):
                    with self.subTest(blocked_op=label):
                        with self.assertRaises(sqlite3.DatabaseError):
                            ro.execute(sql)
            finally:
                ro.close()

    def test_ast_guard_catches_pr440_and_receipts_mutations_and_exempts_locks_and_o_directory(self) -> None:
        bad_cases: Dict[str, str] = {
            "receipts_os_open_db_file": (
                "import os\n"
                "def init_db(db_file):\n"
                "    flags = os.O_CREAT | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)\n"
                "    fd = os.open(str(db_file), flags, 0o600)\n"
                "    os.close(fd)\n"
            ),
            "pr440_shm_os_open": (
                "import os\n"
                "def check_shm(db_path):\n"
                "    shm = f'{db_path}-shm'\n"
                "    fd = os.open(shm, os.O_RDONLY)\n"
                "    os.close(fd)\n"
            ),
            "wal_builtin_open": (
                "def read_wal():\n"
                "    with open('/tmp/receipts.sqlite3-wal', 'rb') as fh:\n"
                "        return fh.read(4)\n"
            ),
            "journal_io_open": (
                "import io\n"
                "def touch_journal(journal):\n"
                "    with io.open(journal, 'rb') as fh:\n"
                "        return fh.read(1)\n"
            ),
            "session_db_path_open": (
                "from pathlib import Path\n"
                "def inspect(session_db):\n"
                "    p = Path(session_db)\n"
                "    with p.open('rb') as fh:\n"
                "        return fh.read(16)\n"
            ),
            "r_db_static_path_open": (
                "from pathlib import Path\n"
                "def inspect(r_db):\n"
                "    with Path.open(r_db, 'rb') as fh:\n"
                "        return fh.read(16)\n"
            ),
            "cross_function_same_flags_name": (
                "import os\n"
                "def fn_a(db_file):\n"
                "    flags = os.O_RDONLY | os.O_DIRECTORY\n"
                "    fd = os.open(str(db_file.parent), flags)\n"
                "    os.close(fd)\n"
                "def fn_b(db_file):\n"
                "    flags = os.O_CREAT | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0)\n"
                "    fd = os.open(str(db_file), flags, 0o600)\n"
                "    os.close(fd)\n"
            ),
            "outer_dir_flags_shadowed_by_local_assign": (
                "import os\n"
                "flags = os.O_RDONLY | os.O_DIRECTORY\n"
                "def init_db(db_file):\n"
                "    flags = os.O_CREAT | os.O_WRONLY\n"
                "    fd = os.open(str(db_file), flags, 0o600)\n"
                "    os.close(fd)\n"
            ),
            "outer_dir_flags_shadowed_by_param": (
                "import os\n"
                "flags = os.O_RDONLY | os.O_DIRECTORY\n"
                "def init_db(db_file, flags):\n"
                "    fd = os.open(str(db_file), flags, 0o600)\n"
                "    os.close(fd)\n"
            ),
            **{f"m_{i}": s for i, s in enumerate(["def f(db_path): db_path.read_bytes()", "def f(r_db): Path.read_text(r_db)", "def f(session_db): session_db.write_bytes(b'x')", "def f(wal_path): wal_path.write_text('x')", "def f(db_path): io.FileIO(db_path, 'r')", "def f(db_path): shutil.copy(db_path, '/tmp/b')", "def f(r_db): shutil.copy2('/tmp/s', r_db)", "def f(): shutil.copyfile('/tmp/a.sqlite3-wal', '/tmp/b')"])},
        }
        for label, snippet in bad_cases.items():
            with self.subTest(bad_case=label):
                found = scan_source_for_sqlite_raw_opens(snippet, filename=f"{label}.py")
                self.assertTrue(found, f"AST guard failed to detect violation in {label}")

        good_cases: Dict[str, str] = {
            "lock_file_os_open": (
                "import os\n"
                "def acquire(lock_path):\n"
                "    return os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)\n"
            ),
            "dot_lock_literal_open": (
                "def acquire():\n"
                "    return open('/var/lib/aimba/train.lock', 'a+', encoding='utf-8')\n"
            ),
            "o_directory_fsync": (
                "import os\n"
                "def sync_dir(db_file):\n"
                "    dir_fd = os.open(str(db_file.parent), os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))\n"
                "    os.fsync(dir_fd)\n"
                "    os.close(dir_fd)\n"
            ),
            "o_directory_via_var": (
                "import os\n"
                "def sync_dir(db_path):\n"
                "    dflags = os.O_RDONLY | os.O_DIRECTORY\n"
                "    dir_fd = os.open(str(db_path.parent), dflags)\n"
                "    os.close(dir_fd)\n"
            ),
            "cross_function_same_p_name": (
                "def fn_a(db_file):\n"
                "    p = str(db_file)\n"
                "    return p\n"
                "def fn_b():\n"
                "    p = '/tmp/readme.txt'\n"
                "    with open(p, 'r') as fh:\n"
                "        return fh.read()\n"
            ),
            "safe_io": "def f(db_path, c): (db_path.parent / 'a.jsonl').read_text(); Path(c).write_bytes(b'1'); shutil.copy2(c, '/tmp/x'); io.FileIO('/tmp/p.txt', 'r')\n",
        }
        bad_cases["attestation_db_raw_open"] = (
            "import os\n"
            "def open_att(att_db):\n"
            "    fd = os.open(str(att_db), os.O_RDWR | os.O_CREAT, 0o644)\n"
            "    os.close(fd)\n"
        )
        bad_cases["sqlite3_connect_arbitrary_var"] = (
            "import os, sqlite3\n"
            "def open_any(ledger_path):\n"
            "    con = sqlite3.connect(str(ledger_path))\n"
            "    fd = os.open(str(ledger_path), os.O_RDWR)\n"
            "    os.close(fd)\n"
            "    con.close()\n"
        )
        bad_cases["sqlite3_connect_self_attr"] = (
            "import os, sqlite3\n"
            "class Store:\n"
            "    def open_store(self):\n"
            "        con = sqlite3.connect(str(self.ledger_path))\n"
            "        fd = os.open(str(self.ledger_path), os.O_RDWR)\n"
            "        os.close(fd)\n"
            "        con.close()\n"
        )
        bad_cases["sqlite3_connect_uri_fstring"] = (
            "import os, sqlite3\n"
            "def open_uri(ledger_path):\n"
            "    con = sqlite3.connect(f'file:{ledger_path}?mode=ro', uri=True)\n"
            "    fd = os.open(str(ledger_path), os.O_RDWR)\n"
            "    os.close(fd)\n"
            "    con.close()\n"
        )
        bad_cases["sqlite3_connect_self_attr_uri"] = (
            "import os, sqlite3\n"
            "class Store:\n"
            "    def open_uri(self):\n"
            "        con = sqlite3.connect(f'file:{self.store_path}?mode=ro', uri=True)\n"
            "        fd = os.open(self.store_path, os.O_RDONLY)\n"
            "        os.close(fd)\n"
            "        con.close()\n"
        )
        good_cases["self_attr_does_not_taint_local"] = (
            "import sqlite3\n"
            "class Store:\n"
            "    def open_store(self):\n"
            "        con = sqlite3.connect(self.ledger_path)\n"
            "        ledger_path = '/tmp/readme.txt'\n"
            "        with open(ledger_path, 'r') as fh:\n"
            "            fh.read()\n"
            "        con.close()\n"
        )
        for label, snippet in good_cases.items():
            with self.subTest(good_case=label):
                found = scan_source_for_sqlite_raw_opens(snippet, filename=f"{label}.py")
                self.assertEqual(found, [], f"AST guard false positive on exempt {label}: {found}")


@unittest.skipUnless(os.name == "posix", "POSIX fcntl(F_SETLK) lock semantics require POSIX")
class TestInitReceiptsDbPosixLockPreservation(unittest.TestCase):
    def test_init_receipts_db_preserves_same_process_fcntl_locks_and_sets_0600(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            r_db = root / "gemini-receipts" / "receipts.sqlite3"

            # 1. Fresh creation via _init_receipts_db must create 0700 dir and 0600 DB file.
            gr._INITIALIZED_RECEIPTS_DBS.clear()
            first_con = gr._init_receipts_db(r_db)
            try:
                self.assertEqual(stat.S_IMODE(r_db.parent.lstat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(r_db.lstat().st_mode), 0o600)
                first_con.execute("CREATE TABLE IF NOT EXISTS _lock_probe (id INTEGER PRIMARY KEY)")
                first_con.execute("INSERT INTO _lock_probe VALUES (1)")
                first_con.commit()
            finally:
                first_con.close()

            # 2. Hold a real read-only SQLite WAL connection + real POSIX fcntl(F_SETLK) locks
            #    on both the DB file and its -shm sidecar in this process.
            ro_con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
            ro_con.execute("SELECT id FROM _lock_probe").fetchall()
            shm_file = Path(f"{r_db}-shm")
            self.assertTrue(shm_file.is_file(), "WAL mode must materialize -shm sidecar")

            db_lock_fd = os.open(str(r_db), os.O_RDWR)
            shm_lock_fd = os.open(str(shm_file), os.O_RDWR)
            init_con: sqlite3.Connection | None = None
            try:
                fcntl.lockf(db_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)
                fcntl.lockf(shm_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)

                # Sanity check: a separate process cannot acquire either lock right now.
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(r_db, 0), "BLOCKED")
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(shm_file, 0), "BLOCKED")

                # Force the full `not already_ready` path in _init_receipts_db().
                gr._INITIALIZED_RECEIPTS_DBS.clear()
                init_con = gr._init_receipts_db(r_db)

                # Regression assertion: _init_receipts_db() must NOT have opened & closed a raw fd,
                # so the separate subprocess must still be rejected by POSIX fcntl(F_SETLK).
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(r_db, 0), "BLOCKED")
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(shm_file, 0), "BLOCKED")
                self.assertEqual(stat.S_IMODE(r_db.lstat().st_mode), 0o600)

                # Anti-tautology control check: proving that a raw os.open()+os.close() on the
                # same DB inode DOES release the process-wide POSIX fcntl(F_SETLK) lock.
                rogue_fd = os.open(str(r_db), os.O_RDONLY)
                os.close(rogue_fd)
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(r_db, 0), "ACQUIRED")
            finally:
                if init_con is not None:
                    init_con.close()
                os.close(shm_lock_fd)
                os.close(db_lock_fd)
                ro_con.close()


@unittest.skipUnless(os.name == "posix", "POSIX fcntl(F_SETLK) lock semantics require POSIX")
class TestOpenAttestationDbPosixLockPreservation(unittest.TestCase):
    def test_open_attestation_db_rw_preserves_fcntl_locks_mode_0644_delete_and_heals_journal(self) -> None:
        import _owner_approval_hmac as ohmac

        with tempfile.TemporaryDirectory() as td:
            att_db = Path(td) / "owner_approval_attestations.sqlite3"
            old_umask = os.umask(0o077)
            try:
                first_con = ohmac._open_attestation_db_rw(att_db)
            finally:
                os.umask(old_umask)
            try:
                self.assertEqual(stat.S_IMODE(att_db.lstat().st_mode), 0o644)
                jmode = str(first_con.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                self.assertEqual(jmode, "delete")
                first_con.execute(
                    "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("s1", "AIMBA_RELEASE_APPROVAL", "B", "a" * 40, "b" * 64, "c" * 64, "chatgpt", "2026-12-27T00:00:00Z", "d" * 64, "oahcom/repo-a", 2),
                )
            finally:
                first_con.close()

            # Hold a real active SQLite read transaction (SHARED_LOCK) + POSIX fcntl(F_SETLK) lock
            # on the DB inode in this process (mirroring TestInitReceiptsDbPosixLockPreservation).
            ro_con = sqlite3.connect(f"file:{att_db}?mode=ro", uri=True, timeout=5.0, isolation_level=None)
            ro_con.execute("BEGIN")
            self.assertEqual(ro_con.execute("SELECT COUNT(*) FROM owner_approval_attestations").fetchone()[0], 1)
            lock_fd = os.open(str(att_db), os.O_RDWR)
            reopen_con: sqlite3.Connection | None = None
            try:
                fcntl.lockf(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0)
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(att_db, 0), "BLOCKED")
                reopen_con = ohmac._open_attestation_db_rw(att_db)
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(att_db, 0), "BLOCKED")
                self.assertEqual(stat.S_IMODE(att_db.lstat().st_mode), 0o644)
                self.assertEqual(str(reopen_con.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "delete")
                self.assertEqual(reopen_con.execute("SELECT COUNT(*) FROM owner_approval_attestations").fetchone()[0], 1)
                rogue_fd = os.open(str(att_db), os.O_RDONLY)
                os.close(rogue_fd)
                self.assertEqual(_subprocess_try_exclusive_fcntl_lock(att_db, 0), "ACQUIRED")
            finally:
                if reopen_con is not None:
                    reopen_con.close()
                os.close(lock_fd)
                ro_con.close()

            # Simulate leftover 0600 hot rollback journal from SIGKILL under UMask=0077;
            # next root-privileged write transaction heals cleanly and keeps DELETE mode and rows.
            journal_path = Path(f"{att_db}-journal")
            journal_path.write_bytes(b"")
            os.chmod(journal_path, 0o600)
            healed = ohmac._open_attestation_db_rw(att_db)
            try:
                healed.execute(
                    "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("s2", "AIMBA_RELEASE_APPROVAL", "C", "e" * 40, "f" * 64, "1" * 64, "chatgpt", "2026-12-27T01:00:00Z", "2" * 64, "oahcom/repo-a", 2),
                )
                self.assertFalse(journal_path.exists())
                self.assertEqual(str(healed.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "delete")
                self.assertEqual(healed.execute("SELECT COUNT(*) FROM owner_approval_attestations").fetchone()[0], 2)
            finally:
                healed.close()


if __name__ == "__main__":
    unittest.main()
