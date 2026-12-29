"""translate-text-two-terminologies-applies-only-one."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "translate-text-two-terminologies-applies-only-one"
GROUP = "terminology"
SERVICES = ["translate"]

_SENTENCE = "Vornalis repaired the old wagon yesterday."
_NAME_TERM = ("Vornalis", "Brelquine")
_THING_TERM = ("wagon", "Tastrovel")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _import_glossary(translate, name: str, source: str, target: str) -> None:
    rows = f"en,fr\n{source},{target}\n".encode()
    translate.import_terminology(
        Name=name,
        MergeStrategy="OVERWRITE",
        TerminologyData={"File": rows, "Format": "CSV"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


def _translate_with(translate, names: list[str]) -> dict:
    return translate.translate_text(
        Text=_SENTENCE, SourceLanguageCode="en", TargetLanguageCode="fr", TerminologyNames=names
    )


def _once_applied(translate, name: str) -> dict:
    """Translate with ``name`` alone until the answer reports it applied (a new import may lag)."""
    delay = 1.0
    for attempt in range(10):
        answer = _translate_with(translate, [name])
        if answer.get("AppliedTerminologies") or attempt == 9:
            return answer
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TranslateText uses one custom terminology per request: each glossary alone rewrites its own
    term, and a request naming two applies exactly one of them, in either order.
    """
    translate = ctx.client("translate")

    names_glossary = ctx.unique_name("sim2real-xlt-gloss-name")
    _import_glossary(translate, names_glossary, *_NAME_TERM)
    ctx.on_cleanup(
        _teardown(
            lambda: translate.delete_terminology(Name=names_glossary), "ResourceNotFoundException"
        )
    )
    things_glossary = ctx.unique_name("sim2real-xlt-gloss-thing")
    _import_glossary(translate, things_glossary, *_THING_TERM)
    ctx.on_cleanup(
        _teardown(
            lambda: translate.delete_terminology(Name=things_glossary), "ResourceNotFoundException"
        )
    )

    for glossary, (source, target) in ((names_glossary, _NAME_TERM), (things_glossary, _THING_TERM)):
        alone = _once_applied(translate, glossary)
        applied = alone.get("AppliedTerminologies", [])
        assert applied == [
            {"Name": glossary, "Terms": [{"SourceText": source, "TargetText": target}]}
        ], f"glossary for {source!r} used alone was reported as {applied!r}"
        assert target in alone["TranslatedText"], (
            f"glossary for {source!r} alone did not write {target!r}: {alone['TranslatedText']!r}"
        )

    glossaries = {names_glossary: _NAME_TERM, things_glossary: _THING_TERM}
    for order in ([names_glossary, things_glossary], [things_glossary, names_glossary]):
        both = _translate_with(translate, order)
        applied = both.get("AppliedTerminologies", [])
        assert len(applied) == 1 and applied[0]["Name"] in glossaries, (
            f"naming both glossaries in order {order!r} reported {applied!r} as applied"
        )
        used = applied[0]["Name"]
        source, target = glossaries[used]
        assert applied[0]["Terms"] == [{"SourceText": source, "TargetText": target}], (
            f"the applied glossary reported terms {applied[0]['Terms']!r}"
        )
        other_target = next(t for n, (_, t) in glossaries.items() if n != used)
        text = both["TranslatedText"]
        assert target in text and other_target not in text, (
            f"with both glossaries named, {target!r} should appear and {other_target!r} should "
            f"not: {text!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
