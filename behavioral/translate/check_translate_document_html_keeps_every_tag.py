"""translate-document-html-keeps-every-tag."""
from __future__ import annotations

from collections import Counter
from html.parser import HTMLParser

from behavioral_harness import tags

CHECK = "translate-document-html-keeps-every-tag"
GROUP = "data-plane"
SERVICES = ["translate"]

_HTML = (
    "<html><body>"
    "<h1>Opening hours of the public library</h1>"
    "<p>The reading room opens at nine in the morning and closes at six in the evening.</p>"
    "<ul>"
    "<li>Children may borrow <b>five</b> books each week.</li>"
    "<li>Adults may keep a book for <i>three</i> weeks.</li>"
    "<li>Please return late books to the front desk.</li>"
    "</ul>"
    '<p>Read the <a href="https://example.com/rules">full rules</a> before your first visit.</p>'
    "</body></html>"
)


class _Tags(HTMLParser):
    """Start tags, their attributes and the visible text of one document."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: Counter = Counter()
        self.hrefs: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags[tag] += 1
        self.hrefs += [v for k, v in attrs if k == "href"]

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())


def _parse(markup: str) -> _Tags:
    parsed = _Tags()
    parsed.feed(markup)
    parsed.close()
    return parsed


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TranslateDocument on text/html returns the same count of every tag and the same link
    target, with the element text translated rather than echoed.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/sync-document.html
    """
    translate = ctx.client("translate")
    source = _parse(_HTML)
    assert sum(source.tags.values()) == 12, f"source tag count is {dict(source.tags)!r}"

    resp = translate.translate_document(
        Document={"Content": _HTML.encode("utf-8"), "ContentType": "text/html"},
        SourceLanguageCode="en",
        TargetLanguageCode="fr",
    )
    assert (resp["SourceLanguageCode"], resp["TargetLanguageCode"]) == ("en", "fr"), (
        f"document reported {resp['SourceLanguageCode']!r} -> {resp['TargetLanguageCode']!r}"
    )
    doc = resp["TranslatedDocument"]
    markup = doc["Content"].decode("utf-8")
    out = _parse(markup)

    assert out.tags == source.tags, (
        f"tag counts changed: source {dict(source.tags)!r}, translated {dict(out.tags)!r}"
    )
    assert out.hrefs == source.hrefs, f"link targets changed from {source.hrefs!r} to {out.hrefs!r}"
    echoed = set(source.text) & set(out.text)
    assert not echoed, f"text segments came back untranslated: {sorted(echoed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
