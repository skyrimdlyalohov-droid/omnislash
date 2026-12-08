#!/usr/bin/env python3
"""Policy tests for the research/ "stdlib-only, opt-in network" invariant.

The service-facing research modules must not depend on third-party packages and
must not perform network I/O as a side effect of training. The only permitted
external import is the optional z3 solver (with a stdlib BFS fallback), and the
only permitted network paths are:
  * explicit ``train_corpus.py --fetch-public`` downloads, and
  * loopback-only corpus generation in ``native_pair_corpus.py``.
"""
import ast
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESEARCH_DIR = os.path.join(REPO_ROOT, "research")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

ALLOWED_EXTERNAL = {"z3"}
# First-party module directories. ``scripts`` is local tooling (no packaged
# dependencies), so a test may import the benchmark from it without being
# mistaken for a third-party package.
LOCAL_MODULE_DIRS = {"research", "osint", "scripts"}


def _parse(name):
    path = os.path.join(RESEARCH_DIR, name)
    with open(path, "r", encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _external_imports(tree):
    stdlib = set(sys.stdlib_module_names)
    external = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in stdlib and root not in LOCAL_MODULE_DIRS:
                    external.add(root)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                continue
            root = (node.module or "").split(".")[0]
            if root and root not in stdlib and root not in LOCAL_MODULE_DIRS:
                if not os.path.exists(os.path.join(RESEARCH_DIR, root + ".py")):
                    external.add(root)
    return external


def _function(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError("function %s not found" % name)


def _called_names(node):
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
            names.add(child.func.id)
        elif isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
            names.add(child.func.attr)
    return names


class TestResearchNetworkPolicy(unittest.TestCase):
    def test_research_imports_are_stdlib_or_optional_z3(self):
        offenders = {}
        for name in sorted(os.listdir(RESEARCH_DIR)):
            if not name.endswith(".py"):
                continue
            external = _external_imports(_parse(name)) - ALLOWED_EXTERNAL
            if external:
                offenders[name] = sorted(external)
        self.assertEqual(offenders, {}, "unexpected third-party imports: %s" % offenders)

    def test_native_pair_corpus_is_loopback_only(self):
        tree = _parse("native_pair_corpus.py")
        control = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "CONTROL_HOST":
                        control = ast.literal_eval(node.value)
        self.assertEqual(control, "127.0.0.1")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute) and func.attr == "create_connection"):
                continue
            self.assertTrue(node.args, "socket.create_connection without address")
            address = node.args[0]
            if isinstance(address, ast.Tuple):
                address = address.elts[0]
            if isinstance(address, ast.Name):
                self.assertEqual(address.id, "CONTROL_HOST")
            else:
                self.assertEqual(ast.literal_eval(address), "127.0.0.1")

    def test_public_downloads_are_opt_in(self):
        tree = _parse("train_corpus.py")
        fetch_public = _function(tree, "_cli_fetch_public")
        self.assertIn("PublicCorpusFetcher", _called_names(fetch_public))
        offline = _function(tree, "train_corpus")
        offline_calls = _called_names(offline)
        self.assertNotIn("PublicCorpusFetcher", offline_calls)
        self.assertNotIn("_download_url", offline_calls)
        self.assertNotIn("_download_url", offline_calls | _called_names(_function(tree, "main")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
