"""Repair plan math: closers, cut points, drops, quotes, receipts."""

from util import XmlCase

import tagmend as engine


class TruncationRecovery(XmlCase):

    def test_rss_showcase_mends_clean(self):
        body = ('<?xml version="1.0"?>'
                "<rss><channel><item><title>He")
        ops, out = self.mended(body)
        self.assertEqual(
            out, '<?xml version="1.0"?>'
            "<rss><channel><item><title>He</title></item></channel>"
            "</rss>")
        self.assertEqual(self.audit(out).verdict, "CLEAN")

    def test_closers_in_reverse_order(self):
        ops, out = self.mended("<a><b><c>")
        self.assertEqual(out, "<a><b><c></c></b></a>")

    def test_unclosed_cdata_closed_before_elements(self):
        _ops, out = self.mended("<a><![CDATA[x")
        self.assertEqual(out, "<a><![CDATA[x]]></a>")

    def test_unclosed_comment_closer(self):
        _ops, out = self.mended("<a><!-- c")
        self.assertEqual(out, "<a><!-- c--></a>")

    def test_unclosed_pi_closer(self):
        _ops, out = self.mended("<a><?pi x")
        self.assertEqual(out, "<a><?pi x?></a>")

    def test_unterminated_doctype_closer(self):
        _ops, out = self.mended("<!DOCTYPE d [<!ENTITY x")
        self.assertIn(out, ("<!DOCTYPE d [<!ENTITY x]>",))
        # the mended doc still has no root element - honest residual
        self.assertIn("XM-013", self.codes(out))

    def test_cut_inside_quote(self):
        _ops, out = self.mended('<a x="1')
        self.assertEqual(out, '<a x="1"/>')

    def test_cut_after_eq(self):
        _ops, out = self.mended("<a x=")
        self.assertEqual(out, '<a x=""/>')

    def test_cut_after_name(self):
        _ops, out = self.mended("<a x")
        self.assertEqual(out, '<a x=""/>')

    def test_cut_after_ws(self):
        _ops, out = self.mended("<a ")
        self.assertEqual(out, "<a />")

    def test_truncated_close_tag_dropped(self):
        ops, out = self.mended("<a><b></b</a>")
        # the </b fragment is dropped; b's real close is fabricated
        # only if the fragment was its only close - here it is
        self.assertEqual(self.audit(out).verdict, "CLEAN")


class StructuralRepairs(XmlCase):

    def test_improper_nesting_auto_closes_inners(self):
        ops, out = self.mended("<a><b><c>x</a></b>")
        self.assertEqual(out, "<a><b><c>x</c></b></a></b>".replace(
            "</a></b>", "</a>"))
        self.assertEqual(self.audit(out).verdict, "CLEAN")

    def test_simple_cross_nesting(self):
        _ops, out = self.mended("<a><b>x</a></b>")
        self.assertEqual(out, "<a><b>x</b></a>")
        self.assertEqual(self.audit(out).verdict, "CLEAN")

    def test_mismatched_close_dropped(self):
        _ops, out = self.mended("<a><b></b></z>")
        self.assertEqual(out, "<a><b></b></a>")

    def test_stray_close_dropped(self):
        _ops, out = self.mended("<a></a></b>")
        self.assertEqual(out, "<a></a>")

    def test_deep_cross_recovers(self):
        body = "<r><a><b><c></r>"
        _ops, out = self.mended(body)
        self.assertEqual(self.audit(out).verdict, "CLEAN")
        self.assertTrue(out.startswith("<r><a><b><c>"))


class CharacterAndAttributeRepairs(XmlCase):

    def test_bare_amp_escaped(self):
        _ops, out = self.mended("<a>Tom & Jerry</a>")
        self.assertEqual(out, "<a>Tom &amp; Jerry</a>")

    def test_stray_angle_escaped(self):
        _ops, out = self.mended("<a>5 < 6</a>")
        self.assertEqual(out, "<a>5 &lt; 6</a>")

    def test_undeclared_entity_escaped(self):
        _ops, out = self.mended("<a>&foo;</a>")
        self.assertEqual(out, "<a>&amp;foo;</a>")

    def test_malformed_ref_escaped(self):
        _ops, out = self.mended("<a>&12</a>")
        self.assertEqual(out, "<a>&amp;12</a>")

    def test_invalid_charref_escaped(self):
        _ops, out = self.mended("<a>&#0;</a>")
        self.assertEqual(out, "<a>&amp;#0;</a>")

    def test_control_char_dropped(self):
        _ops, out = self.mended("<a>\x01</a>")
        self.assertEqual(out, "<a></a>")
        self.assertEqual(self.audit(out).verdict, "CLEAN")

    def test_unquoted_attr_quoted(self):
        _ops, out = self.mended("<a x=1/>")
        self.assertEqual(out, '<a x="1"/>')

    def test_unquoted_attr_escapes_angle(self):
        _ops, out = self.mended("<a x=a<b/>")
        self.assertEqual(out, '<a x="a&lt;b"/>')

    def test_unquoted_attr_escapes_bare_amp(self):
        _ops, out = self.mended("<a x=a&b/>")
        self.assertEqual(out, '<a x="a&amp;b"/>')

    def test_unquoted_attr_keeps_valid_ref(self):
        _ops, out = self.mended("<a x=&amp;/>")
        self.assertEqual(out, '<a x="&amp;"/>')

    def test_duplicate_attr_dropped(self):
        _ops, out = self.mended('<a x="1" x="2"/>')
        self.assertEqual(out, '<a x="1" />')

    def test_jammed_attrs_separated(self):
        _ops, out = self.mended('<a x="1"y="2"/>')
        self.assertEqual(out, '<a x="1" y="2"/>')

    def test_angle_in_attr_escaped(self):
        _ops, out = self.mended('<a x="a<b"/>')
        self.assertEqual(out, '<a x="a&lt;b"/>')

    def test_valid_refs_untouched(self):
        body = "<a>&amp;&lt;&gt;&quot;&apos;&#38;</a>"
        _ops, out = self.mended(body)
        self.assertEqual(out, body)

    def test_bare_amp_in_attr_value(self):
        _ops, out = self.mended('<a x="a & b"/>')
        self.assertEqual(out, '<a x="a &amp; b"/>')

    def test_bare_amp_deep_in_attr(self):
        _ops, out = self.mended('<a x="&amp; and & too"/>')
        self.assertEqual(out, '<a x="&amp; and &amp; too"/>')


class PlanAndOpsContract(XmlCase):

    def test_ops_sorted_nonoverlapping(self):
        ops = engine.plan_ops("<a x=1 & <b></z>")
        prev_end = 0
        for o in ops:
            self.assertLessEqual(prev_end, o.offset)
            self.assertLessEqual(o.offset, o.end)
            prev_end = o.end

    def test_every_op_cites_a_code(self):
        ops = engine.plan_ops("<a><b x=1 &")
        for o in ops:
            self.assertIn(o.code, [c[0] for c in engine.TAXONOMY])
            self.assertTrue(o.label)

    def test_clean_input_has_no_ops(self):
        self.assertEqual(engine.plan_ops("<a>ok</a>"), [])

    def test_residual_cases_flag_only(self):
        for body in ("<a/><b/>", "text<a/>", "<p:a/>"):
            res = self.audit(body)
            ops = engine.plan_ops(body)
            self.assertFalse(any(o.code in ("XM-011", "XM-012",
                                             "XM-026") for o in ops))
            self.assertTrue(any(f.code in ("XM-011", "XM-012",
                                          "XM-026")
                               for f in res.findings))
