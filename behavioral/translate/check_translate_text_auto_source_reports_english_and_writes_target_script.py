"""translate-text-auto-source-reports-english-and-writes-target-script."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "translate-text-auto-source-reports-english-and-writes-target-script"
GROUP = "data-plane"
SERVICES = ["translate"]

# Fifteen plain English words, no names or numbers, so every output letter is the target's own.
_SENTENCE = "The old farmer walked slowly across the green field to feed his hungry brown cows."

# Unicode ranges of the letters each non-Latin target is written in.
_SCRIPTS = {
    "ja": ((0x3040, 0x309F), (0x30A0, 0x30FF), (0x4E00, 0x9FFF)),
    "ar": ((0x0600, 0x06FF), (0x0750, 0x077F)),
    "hi": ((0x0900, 0x097F),),
}
_MIN_SCRIPT_SHARE = 0.5
_MAX_SOURCE_OVERLAP = 0.3

# Function words of each Latin-script target; at least two appear in any sentence of that language.
_FUNCTION_WORDS = {
    "es": {
        "el", "la", "los", "las", "un", "una", "del", "al", "de", "por", "para", "su", "sus", "en",
        "y",
    },
    "fr": {
        "le", "la", "les", "un", "une", "du", "de", "des", "à", "au", "aux", "pour", "ses", "son",
        "sa", "en",
    },
    "de": {
        "der", "die", "das", "den", "dem", "des", "ein", "eine", "einen", "eines", "um", "zu",
        "über", "und", "seine", "seinen",
    },
}
_LATIN = ((0x41, 0x5A), (0x61, 0x7A), (0xC0, 0x24F))
_MIN_LATIN_SHARE = 0.9
_MIN_FUNCTION_WORDS = 2


def _words(text: str) -> set[str]:
    return set(re.findall(r"\w+", text.lower()))


def _script_share(text: str, ranges) -> tuple[float, int]:
    letters = [c for c in text if c.isalpha()]
    inside = sum(1 for c in letters if any(lo <= ord(c) <= hi for lo, hi in ranges))
    return (inside / len(letters) if letters else 0.0), len(letters)


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """TranslateText with source `auto` reports `en` for an English sentence and returns text in
    each target's own writing system, Latin-script targets with their own function words, not
    the English input carried through.

    Reference: https://docs.aws.amazon.com/translate/latest/dg/what-is-languages.html
    """
    translate = ctx.client("translate")
    source_words = _words(_SENTENCE)
    assert len(re.findall(r"\w+", _SENTENCE)) == 15, "the probe sentence must hold 15 words"

    for target in ("es", "fr", "de", "ja", "ar", "hi"):
        resp = translate.translate_text(
            Text=_SENTENCE, SourceLanguageCode="auto", TargetLanguageCode=target
        )
        assert resp["SourceLanguageCode"] == "en", (
            f"auto detection on English text into {target!r} reported {resp['SourceLanguageCode']!r}"
        )
        assert resp["TargetLanguageCode"] == target, (
            f"asked for {target!r}, response names {resp['TargetLanguageCode']!r}"
        )
        out = resp["TranslatedText"]
        shared = source_words & _words(out)
        overlap = len(shared) / len(source_words)
        assert overlap <= _MAX_SOURCE_OVERLAP, (
            f"{target!r} output keeps {sorted(shared)!r} of the English words "
            f"({overlap:.2f} > {_MAX_SOURCE_OVERLAP}): {out!r}"
        )
        ranges, need = (
            (_SCRIPTS[target], _MIN_SCRIPT_SHARE) if target in _SCRIPTS else (_LATIN, _MIN_LATIN_SHARE)
        )
        share, letters = _script_share(out, ranges)
        assert letters >= 5, f"{target!r} output has only {letters} letters: {out!r}"
        assert share >= need, (
            f"only {share:.2f} of the {letters} letters in the {target!r} output are in its "
            f"script (need {need}): {out!r}"
        )
        if target in _FUNCTION_WORDS:
            found = _FUNCTION_WORDS[target] & _words(out)
            assert len(found) >= _MIN_FUNCTION_WORDS, (
                f"the {target!r} output holds {sorted(found)!r} of that language's function words "
                f"(need {_MIN_FUNCTION_WORDS}): {out!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
