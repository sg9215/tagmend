"""Tokenizer shapes, positions, BOM/CRLF preservation."""

from util import XmlCase

import tagmend as engine


class TokenShapes(XmlCase):

    def events(self, body):
        text = body[1:] if body.startswith(engine.BOM) else body
        ev, _f, _ls = engine.tokenize(text)
        return ev

    def test_kinds_emitted(self):
        body = ('<?xml version="1.0"?><!-- c --><!DOCTYPE a []>'
                '<a href="u"><b/><![CDATA[x]]><?pi?></a>')
        kinds = [e["kind"] for e in self.events(body)]
        self.assertEqual(kinds, ["xmldecl", "comment", "doctype",
                                 "start", "start", "cdata", "pi",
                                 "close"])

    def test_self_closing_detected(self):
        body = "<a><br/></a>"
        ev = self.events(body)
        self.assertTrue(ev[1].get("self_closing"))
        self.assertFalse(ev[0].get("self_closing"))

    def test_attrs_parsed(self):
        body = '<a x="1" y=\'2\'/>'
        ev = self.events(body)
        attrs = {a["name"]: a["value"] for a in ev[0]["attrs"]}
        self.assertEqual(attrs, {"x": "1", "y": "2"})

    def test_quoted_value_with_gt(self):
        body = '<a title="a>b"/>'
        ev = self.events(body)
        self.assertEqual(ev[0]["attrs"][0]["value"], "a>b")

    def test_cdata_opaque_content(self):
        body = "<a><![CDATA[ <x> & ] ]]></a>"
        ev = self.events(body)
        self.assertEqual(ev[1]["body"], " <x> & ] ")

    def test_entity_ref_token(self):
        body = "<a>&amp;&#38;&#x26;</a>"
        ev = self.events(body)
        refs = [e for e in ev if e["kind"] == "eref"]
        self.assertEqual(len(refs), 3)

    def test_text_token_bounds(self):
        body = "<a>hello</a>"
        ev = self.events(body)
        self.assertEqual((ev[1]["start"], ev[1]["end"]), (3, 8))

    def test_nested_same_names(self):
        body = "<a><a></a></a>"
        _ops, out = self.mended(body)
        self.assertEqual(out, body)

    def test_bom_stripped_for_scanning(self):
        res = self.audit(engine.BOM + "<a/>")
        self.assertTrue(res.bom)
        self.assertEqual(res.verdict, "CLEAN")

    def test_crlf_preserved_in_mended(self):
        body = "<a>\r\n<b>x</b>\r\n"
        _ops, out = self.mended(body)
        self.assertIn("\r\n", out)

    def test_bom_preserved_in_mended(self):
        body = engine.BOM + "<a><b>"
        _ops, out = self.mended(body)
        self.assertTrue(out.startswith(engine.BOM))

    def test_late_xmldecl_is_pi_family(self):
        body = '<a/><?xml version="1.0"?>'
        ev = self.events(body)
        self.assertEqual(ev[1]["kind"], "xmldecl")

    def test_doctype_subset_captured(self):
        body = '<!DOCTYPE a [<!ENTITY x "y">]><a/>'
        ev = self.events(body)
        self.assertIn("x", ev[0]["subset"])

    def test_empty_input_events(self):
        self.assertEqual(self.events(""), [])

    def test_line_starts(self):
        body = "a\nb\nc"
        _ev, _f, ls = engine.tokenize(body)
        self.assertEqual(ls, [0, 2, 4])

    def test_position_of_second_line(self):
        body = "<a>\n<b>"
        line, col = engine._pos(body, [0, 4], 4)
        self.assertEqual((line, col), (2, 1))

    def test_unterminated_close_tag_event(self):
        body = "<a></b"
        ev = self.events(body)
        self.assertTrue(ev[1].get("truncated"))

    def test_scanner_survives_garbage(self):
        for body in ("<", "&", "<<<", "&&&", "<! > ", "<? >", "<a<b>",
                     "</ >", "<!----", "</a></a></a>"):
            res = self.audit(body)          # must not raise or loop
            self.assertIn(res.verdict, ("CLEAN", "BROKEN", "REFUSE"))
