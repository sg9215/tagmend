"""One regression test per defect discovered while building tagmend."""

from util import XmlCase

import tagmend as engine


class Regressions(XmlCase):

    def test_reg_001_cut_inside_quote_must_close_quote(self):
        # the repair once inserted "/>" alone, leaving the attribute
        # quote unclosed; now it inserts "\"/>"
        _ops, out = self.mended('<a x="1')
        self.assertEqual(out, '<a x="1"/>')
        self.assertEqual(self.audit(out).verdict, "CLEAN")

    def test_reg_002_declared_entity_is_not_undeclared(self):
        body = ('<!DOCTYPE a [<!ENTITY foo "x">]><a>&foo;</a>')
        self.assert_code(body, "XM-017", present=False)

    def test_reg_003_duplicate_attribute_is_flagged(self):
        self.assert_code('<a x="1" x="2"/>', "XM-021")

    def test_reg_004_own_namespace_declaration_counts(self):
        # the element declares xmlns:ws itself; its own prefix used to
        # be flagged because the scope was pushed after the check
        self.assert_code('<ws:a xmlns:ws="u"/>', "XM-026",
                         present=False)

    def test_reg_005_xmlns_declaration_attrs_not_flagged(self):
        self.assert_code('<a xmlns:b="u" b:x="1"/>', "XM-026",
                         present=False)

    def test_reg_006_fabricated_not_double_counted(self):
        # fidelity once double-counted edit growth via 'fabricated'
        body = "<a x=1/>"
        ops = engine.plan_ops(body)
        out = engine.apply_ops(body, ops)
        fid = engine.fidelity(body, ops, out)
        ins_only = sum(len(o.new) for o in ops if o.kind == "INSERT")
        self.assertEqual(fid["out_len"],
                         fid["orig"] - fid["dropped"] - fid["repaired"]
                         + fid["produced"] + ins_only)

    def test_reg_007_info_only_findings_keep_clean_verdict(self):
        # a DOCTYPE is legal XML; XM-027 is advisory
        self.assertEqual(self.verdict("<!DOCTYPE a []><a/>"), "CLEAN")

    def test_reg_008_control_char_in_text_gets_drop_op(self):
        body = "<a>\x01</a>"
        ops = engine.plan_ops(body)
        self.assertTrue(any(o.kind == "DROP" and o.code == "XM-018"
                            for o in ops))
        out = engine.apply_ops(body, ops)
        self.assertEqual(out, "<a></a>")

    def test_reg_009_truncated_close_tag_fragment_dropped(self):
        # a close tag cut off mid-flight used to stay in the mended
        # output; now its bytes are dropped with a citation
        ops = engine.plan_ops("<a><b></b")
        self.assertTrue(any(o.kind == "DROP" and o.code == "XM-008"
                             for o in ops))
        out = engine.apply_ops("<a><b></b", ops)
        self.assertEqual(out, "<a><b></b></a>")

    def test_reg_010_jammed_attributes_get_separator(self):
        ops = engine.plan_ops('<a x="1"y="2"/>')
        self.assertTrue(any(o.kind == "INSERT" and o.new == " "
                             and o.code == "XM-023" for o in ops))

    def test_reg_011_invalid_charref_escaped_not_dropped(self):
        _ops, out = self.mended("<a>&#0;</a>")
        self.assertEqual(out, "<a>&amp;#0;</a>")

    def test_reg_012_late_xml_declaration_flagged(self):
        self.assert_code('<!-- c --><?xml version="1.0"?><a/>', "XM-025")

    def test_reg_013_valid_refs_untouched_by_attr_quoting(self):
        # quoting an unquoted value once escaped even valid refs
        _ops, out = self.mended("<a x=&amp;/>")
        self.assertEqual(out, '<a x="&amp;"/>')

    def test_reg_014_ns_scope_pops_on_improper_close(self):
        # ns_stack used to leak entries on the auto-close path
        body = '<a xmlns:u="1"><u:b>x</u:b></a><u:c/>'
        res = self.audit(body)
        # u:c is outside a's scope -> undeclared prefix (1 finding);
        # the u:b inside must NOT be double-flagged
        self.assertEqual([f.code for f in res.findings
                          if f.code == "XM-026"], ["XM-026"])

    def test_reg_015_mixed_truncation_closes_constructs_first(self):
        # cdata/comment closers must land before element closers
        _ops, out = self.mended("<a><!-- c")
        self.assertEqual(out, "<a><!-- c--></a>")

    def test_reg_016_stray_close_on_empty_stack_dropped(self):
        ops = engine.plan_ops("</a>")
        self.assertTrue(any(o.kind == "DROP" and o.code == "XM-009"
                            for o in ops))
