"""Fidelity accounting: every character of the original is classified."""

from util import XmlCase

import tagmend as engine


class FidelityIdentity(XmlCase):

    def check(self, body):
        ops = engine.plan_ops(body)
        out = engine.apply_ops(body, ops)
        fid = engine.fidelity(body, ops, out)
        ins_only = sum(len(o.new) for o in ops if o.kind == "INSERT")
        # every original character is kept, repaired or dropped
        self.assertEqual(fid["orig"],
                         fid["kept"] + fid["repaired"] + fid["dropped"],
                         (body, fid))
        # the output length is fully explained by the ops
        self.assertEqual(
            fid["out_len"],
            fid["orig"] - fid["dropped"] - fid["repaired"]
            + fid["produced"] + ins_only, (body, fid))
        return fid

    def test_identity_holds_across_shapes(self):
        for body in (
            "<a>",
            "<a><b><c>",
            "<a x=1 y=2>",
            "<a>Tom & Jerry</a>",
            "<a>5 < 6</a>",
            "<a>&foo;</a>",
            "<a>\x01</a>",
            "<a x=\"a<b\"/>",
            '<a x="1" x="2"/>',
            "<a><b>x</a></b>",
            "<a><b></b></z>",
            '<a x="1"y="2"/>',
            "<a><!--c",
            "<a><![CDATA[x",
        ):
            self.check(body)

    def test_kept_verbatim_percentage(self):
        fid = self.check("<a>abcdef</a><b>")
        # orig 16 chars: "<a>abcdef</a><b>", nothing dropped or edited
        self.assertEqual(fid["kept"], 16)
        self.assertEqual(fid["dropped"], 0)
        self.assertEqual(fid["fabricated"], 4)   # "</b>"

    def test_dropped_counted_per_code(self):
        fid = self.check('<a x="1" x="2"/>')
        self.assertEqual(fid["dropped"], 5)    # bytes of 'x="2"'

    def test_fabricated_is_inserted_only(self):
        fid = self.check("<a><b>")
        # fabricated: "</b></a>" = 8 chars, nothing else touched
        self.assertEqual(fid["fabricated"], 8)

    def test_repaired_spans_counted(self):
        fid = self.check("<a>& x</a>")
        # '&' (1 char) rewritten into '&amp;' (5 chars)
        self.assertEqual(fid["repaired"], 1)
        self.assertEqual(fid["produced"], 5)

    def test_bom_counts_as_kept(self):
        body = engine.BOM + "<a><b>"
        ops = engine.plan_ops(body)
        out = engine.apply_ops(body, ops)
        fid = engine.fidelity(body, ops, out)
        self.assertEqual(fid["orig"], 7)
        self.assertEqual(fid["kept"], 7)      # BOM + <a><b untouched
        self.assertEqual(fid["fabricated"], 8)  # "</b></a>"
        self.assertTrue(out.startswith(engine.BOM))

    def test_receipt_renders_identity(self):
        body = "<a><b>"
        ops = engine.plan_ops(body)
        out = engine.apply_ops(body, ops)
        before = self.audit(body)
        after = self.audit(out)
        fid = engine.fidelity(body, ops, out)
        receipt = engine.render_receipt(before, after, ops, fid,
                                        "case.xml.mended.xml", "case.xml")
        self.assertIn("identity:", receipt)
        self.assertIn("fabricated", receipt)
        self.assertIn("8 chars", receipt)   # "</b></a>"
