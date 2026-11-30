"""translate-document-html-do-not-translate-span-kept-verbatim."""
from __future__ import annotations

from html.parser import HTMLParser

from behavioral_harness import tags

CHECK = "translate-document-html-do-not-translate-span-kept-verbatim"
GROUP = "document"
SERVICES = ["translate"]

_PHRASE = "the old wooden bridge"
_MARKED = (
    "<html><body><p>Every summer we walk across "
    f'<span translate="no">{_PHRASE}</span> to the village market.</p></body></html>'
)
_UNMARKED = (
    "<html><body><p>Every summer we walk across "
    f"<span>{_PHRASE}</span> to the village market.</p></body></html>"
)


class _Spans(HTMLParser):
    """Collects each span's translate attribute and text, the paragraph text before and after
    the span, and the tag sequence."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.spans: list[tuple[str | None, str]] = []
        self.before: list[str] = []
        self.after: list[str] = []
        self._open: list[str | None] = []
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag == "span":
            self._open.append(dict(attrs).get("translate"))
            self._text = []

    def handle_endtag(self, tag):
        if tag == "span" and self._open:
            self.spans.append((self._open.pop(), "".join(self._text)))

    def handle_data(self, data):
        if self._open:
            self._text.append(data)
        elif self.spans:
            self.after.append(data)
        else:
            self.before.append(data)


def _translate(translate, html: str) -> tuple[str, _Spans]:
    resp = translate.translate_document(
        Document={"Content": html.encode("utf-8"), "ContentType": "text/html"},
        SourceLanguageCode="en",
        TargetLanguageCode="de",
    )
    assert (resp["SourceLanguageCode"], resp["TargetLanguageCode"]) == ("en", "de"), (
        f"expected the en to de pair echoed, got "
        f"{(resp['SourceLanguageCode'], resp['TargetLanguageCode'])!r}"
    )
    out = resp["TranslatedDocument"]["Content"].decode("utf-8")
    parsed = _Spans()
    parsed.feed(out)
    return out, parsed


@tags(
    "axis:happy-path",
    "cap:unclassified",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An HTML document translates around a translate="no" span, whose text comes back
    verbatim, while the same span without the attribute is translated like the rest.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/customizing-translations-tags.html
    """
    translate = ctx.client("translate")

    marked_out, marked = _translate(translate, _MARKED)
    assert marked.spans == [("no", _PHRASE)], (
        f"expected one translate=no span holding the phrase verbatim, got {marked.spans!r}"
    )
    outside_before = "".join(marked.before).strip()
    outside_after = "".join(marked.after).strip()
    assert outside_before and outside_after, (
        f"the protected span should still sit inside translated text on both sides, got "
        f"{outside_before!r} before and {outside_after!r} after it"
    )
    assert "Every summer" not in marked_out and "village market" not in marked_out, (
        f"text outside the protected span should be translated, got {marked_out!r}"
    )
    assert marked.tags[:3] == ["html", "body", "p"] and marked.tags.count("span") == 1, (
        f"expected the html/body/p/span structure kept, got tags {marked.tags!r}"
    )

    unmarked_out, unmarked = _translate(translate, _UNMARKED)
    assert len(unmarked.spans) == 1, (
        f"expected the unmarked span kept as one span, got {unmarked.spans!r}"
    )
    attr, text = unmarked.spans[0]
    assert attr is None, f"the unmarked span should carry no translate attribute, got {attr!r}"
    assert text.strip() and text.strip() != _PHRASE and "wooden" not in text.lower(), (
        f"the span without translate=no should hold a translation of the phrase, got {text!r}"
    )
    assert "".join(unmarked.after).strip(), (
        f"translated text should still follow the unmarked span, got {unmarked_out!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
