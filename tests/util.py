"""Shared helpers for the tagmend test suite. Builds throwaway XML
files; nothing here touches the network or anything outside self.tmp."""

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))))

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import tagmend as engine

ENGINE = _os.path.join(_os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))), "tagmend.py")


class XmlCase(unittest.TestCase):
    """Test case with a temp directory and XML builders."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tm-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    # -- builders ---------------------------------------------------------
    def xml(self, body, name="case.xml"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(body)
        return path

    # -- engine shorthands ------------------------------------------------
    def audit(self, body):
        return engine.audit_text(body)

    def codes(self, body):
        return [f.code for f in self.audit(body).findings]

    def assert_code(self, body, code, present=True):
        res = self.audit(body)
        found = [f for f in res.findings if f.code == code]
        if present:
            self.assertTrue(found,
                            "%s expected for:\n%r\n got %s" %
                            (code, body, [f.code for f in res.findings]))
        else:
            self.assertFalse(found,
                             "%s must NOT fire for:\n%r\n got %s" %
                             (code, body, [f.code for f in res.findings]))

    def verdict(self, body):
        return self.audit(body).verdict

    def mended(self, body):
        ops = engine.plan_ops(body)
        out = engine.apply_ops(body, ops)
        return ops, out

    # -- CLI shorthands ---------------------------------------------------
    def cli(self, *argv):
        proc = subprocess.run(
            [sys.executable, ENGINE] + [str(a) for a in argv],
            capture_output=True, text=True, timeout=60, cwd=self.tmp)
        return proc.returncode, proc.stdout, proc.stderr
