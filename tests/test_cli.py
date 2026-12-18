"""CLI contract: subcommands, exit codes, reports, consent gates."""

from util import XmlCase

import json
import os


class CliAudit(XmlCase):

    def test_version(self):
        code, out, _err = self.cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("tagmend", out)

    def test_audit_clean_exit_0(self):
        path = self.xml("<a>ok</a>")
        code, out, _err = self.cli("audit", path)
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)

    def test_audit_findings_exit_1(self):
        path = self.xml("<a><b>")
        code, out, _err = self.cli("audit", path)
        self.assertEqual(code, 1)
        self.assertIn("BROKEN", out)
        self.assertIn("XM-002", out)

    def test_audit_refuse_exit_2(self):
        path = self.xml("<a>\x00</a>")
        code, out, _err = self.cli("audit", path)
        self.assertEqual(code, 2)

    def test_missing_file_exit_2(self):
        code, _out, err = self.cli("audit", "no-such-file.xml")
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_usage_error_exit_2(self):
        code, _out, _err = self.cli("audit")
        self.assertEqual(code, 2)

    def test_reports_written_atomically(self):
        path = self.xml("<a><b>")
        md = os.path.join(self.tmp, "r.md")
        js = os.path.join(self.tmp, "r.json")
        code, _out, _err = self.cli("audit", path, "-o", md,
                                    "--report-json", js)
        self.assertEqual(code, 1)
        with open(md, encoding="utf-8") as fh:
            md_text = fh.read()
        self.assertIn("verdict: **BROKEN**", md_text)
        payload = json.load(open(js, encoding="utf-8"))
        self.assertEqual(payload["verdict"], "BROKEN")
        self.assertEqual(payload["exit_code"], 1)
        self.assertEqual(payload["entities"]["expanded"], 0)

    def test_json_masks_credentials(self):
        path = self.xml("<a>api_key = sk-ant-"
                        "0123456789abcdef0123</a>")
        js = os.path.join(self.tmp, "r.json")
        self.cli("audit", path, "--report-json", js)
        raw = open(js, encoding="utf-8").read()
        self.assertNotIn("0123456789abcdef0123", raw)

    def test_deterministic_reports(self):
        path = self.xml("<a>Tom & Jerry<b x=1")
        md1 = os.path.join(self.tmp, "a1.md")
        md2 = os.path.join(self.tmp, "a2.md")
        self.cli("audit", path, "-o", md1)
        self.cli("audit", path, "-o", md2)
        self.assertEqual(open(md1, "rb").read(),
                         open(md2, "rb").read())


class CliRepair(XmlCase):

    def test_plan_only_writes_nothing_exit_3(self):
        path = self.xml("<a><b>")
        code, out, _err = self.cli("repair", path)
        self.assertEqual(code, 3)
        self.assertIn("consent NOT given", out)
        self.assertEqual(os.listdir(self.tmp), ["case.xml"])

    def test_yes_writes_mended_and_receipt(self):
        path = self.xml("<a><b>")
        code, out, _err = self.cli("repair", path, "--yes")
        self.assertEqual(code, 0)
        mended = os.path.join(self.tmp, "case.xml.mended.xml")
        self.assertTrue(os.path.exists(mended))
        self.assertIn("repair receipt", out)
        self.assertIn("consent: --yes given", out)

    def test_refuses_overwriting_original(self):
        path = self.xml("<a><b>")
        code, _out, err = self.cli("repair", path, "--yes", "-o", path)
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite the original", err)

    def test_refuses_existing_output(self):
        path = self.xml("<a><b>")
        other = self.xml("<a/>", name="other.xml")
        code, _out, err = self.cli("repair", path, "--yes", "-o", other)
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite existing", err)

    def test_nothing_repairable_exit_4(self):
        path = self.xml("<a/><b/>")
        code, _out, err = self.cli("repair", path, "--yes")
        self.assertEqual(code, 4)

    def test_refuse_input_blocks_repair(self):
        path = self.xml("<a>\x00</a>")
        code, _out, _err = self.cli("repair", path, "--yes")
        self.assertEqual(code, 2)
        self.assertEqual(os.listdir(self.tmp), ["case.xml"])

    def test_residue_exit_1(self):
        path = self.xml("<a><b x=1 flag/>")
        code, out, _err = self.cli("repair", path, "--yes")
        self.assertEqual(code, 1)
        self.assertIn("residual findings", out)
        self.assertIn("XM-022", out)

    def test_receipt_counts_ops(self):
        path = self.xml("<a><b>")
        code, out, _err = self.cli("repair", path, "--yes")
        self.assertIn("2 inserts", out)

    def test_original_hash_unchanged_after_all_modes(self):
        import hashlib
        path = self.xml("<a><b>Tom & Jerry</a>")
        before = hashlib.sha256(
            open(path, "rb").read()).hexdigest()
        self.cli("audit", path)
        self.cli("repair", path)
        self.cli("repair", path, "--yes")
        self.cli("repair", path, "--yes",
                 "-o", os.path.join(self.tmp, "again.mended.xml"))
        after = hashlib.sha256(
            open(path, "rb").read()).hexdigest()
        self.assertEqual(before, after)

    def test_double_repair_is_refused(self):
        # the mended copy already exists; rerunning without -o refuses
        path = self.xml("<a><b>")
        self.cli("repair", path, "--yes")
        code, _out, _err = self.cli("repair", path, "--yes")
        self.assertEqual(code, 2)


class CliCodes(XmlCase):

    def test_codes_deterministic(self):
        _c1, out1, _e = self.cli("codes")
        _c2, out2, _e = self.cli("codes")
        self.assertEqual(out1, out2)
        self.assertIn("entity-bomb", out1)
        self.assertIn("injection-content", out1)
