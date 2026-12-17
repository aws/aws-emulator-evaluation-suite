"""translate-text-back-translation-recovers-english-content-words."""

from __future__ import annotations

import re
import string

from behavioral_harness import tags

CHECK = "translate-text-back-translation-recovers-english-content-words"
GROUP = "data-plane"
SERVICES = ["translate"]

_SENTENCE = (
    "A tired young doctor quietly opened the heavy wooden door of the small village hospital."
)
_CONTENT = {
    "tired",
    "young",
    "doctor",
    "quietly",
    "opened",
    "heavy",
    "wooden",
    "door",
    "small",
    "village",
    "hospital",
}
# Inflections and synonyms a back translation uses for a content word, read as that word.
_SAME_AS = {
    "exhausted": "tired",
    "weary": "tired",
    "fatigued": "tired",
    "youthful": "young",
    "physician": "doctor",
    "doctors": "doctor",
    "silently": "quietly",
    "softly": "quietly",
    "quiet": "quietly",
    "open": "opened",
    "opens": "opened",
    "opening": "opened",
    "wood": "wooden",
    "doors": "door",
    "little": "small",
    "tiny": "small",
    "villages": "village",
    "hospitals": "hospital",
}
_MIN_RECOVERED = 0.6
_MAX_SOURCE_OVERLAP = 0.3

# Letters of each non-Latin target's writing system.
_SCRIPTS = {
    "ja": ((0x3040, 0x309F), (0x30A0, 0x30FF), (0x4E00, 0x9FFF)),
    "ar": ((0x0600, 0x06FF), (0x0750, 0x077F)),
    "hi": ((0x0900, 0x097F),),
}
_MIN_SCRIPT_SHARE = 0.5

# Function words of each Latin-script target; at least two appear in any sentence of that language.
_FUNCTION_WORDS = {
    "es": {
        "el",
        "la",
        "los",
        "las",
        "un",
        "una",
        "del",
        "al",
        "de",
        "por",
        "para",
        "su",
        "sus",
        "en",
        "y",
    },
    "fr": {
        "le",
        "la",
        "les",
        "un",
        "une",
        "du",
        "de",
        "des",
        "à",
        "au",
        "aux",
        "pour",
        "ses",
        "son",
        "sa",
        "en",
    },
    "de": {
        "der",
        "die",
        "das",
        "den",
        "dem",
        "des",
        "ein",
        "eine",
        "einen",
        "eines",
        "um",
        "zu",
        "über",
        "und",
        "seine",
        "seinen",
    },
}
_LATIN = ((0x41, 0x5A), (0x61, 0x7A), (0xC0, 0x24F))
_MIN_LATIN_SHARE = 0.9
_MIN_FUNCTION_WORDS = 2


def _normalised_words(text: str) -> set[str]:
    """Words after lowercasing and replacing ASCII punctuation with spaces."""
    table = str.maketrans({c: " " for c in string.punctuation})
    return set(text.lower().translate(table).split())


def _script_share(text: str, ranges) -> tuple[float, int]:
    """Share of the letters of ``text`` inside ``ranges``, and the letter count."""
    letters = [c for c in text if c.isalpha()]
    inside = sum(1 for c in letters if any(lo <= ord(c) <= hi for lo, hi in ranges))
    return (inside / len(letters) if letters else 0.0), len(letters)


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """English translated into es, fr, de, ja, ar and hi and back recovers at least 60% of the
    sentence's content words, counting their inflections and synonyms; each forward leg reports en
    to its target and returns text in the target's script and language, keeping few English words.
    """
    translate = ctx.client("translate")
    assert len(_SENTENCE.split()) == 15, "the probe sentence must hold 15 words"
    assert _CONTENT <= _normalised_words(_SENTENCE), "content words must come from the sentence"

    for target in ("es", "fr", "de", "ja", "ar", "hi"):
        forward = translate.translate_text(
            Text=_SENTENCE, SourceLanguageCode="en", TargetLanguageCode=target
        )
        assert (forward["SourceLanguageCode"], forward["TargetLanguageCode"]) == ("en", target), (
            f"forward leg reported {forward['SourceLanguageCode']!r} -> "
            f"{forward['TargetLanguageCode']!r}"
        )
        middle = forward["TranslatedText"]
        ranges, need = (
            (_SCRIPTS[target], _MIN_SCRIPT_SHARE)
            if target in _SCRIPTS
            else (_LATIN, _MIN_LATIN_SHARE)
        )
        script, letters = _script_share(middle, ranges)
        assert letters >= 5 and script >= need, (
            f"{script:.2f} of the {letters} letters of the {target!r} intermediate are in its "
            f"script (need {need}): {middle!r}"
        )
        if target in _FUNCTION_WORDS:
            found = _FUNCTION_WORDS[target] & set(re.findall(r"\w+", middle.lower()))
            assert len(found) >= _MIN_FUNCTION_WORDS, (
                f"the {target!r} intermediate holds {sorted(found)!r} of that language's function "
                f"words (need {_MIN_FUNCTION_WORDS}): {middle!r}"
            )
        kept = _CONTENT & _normalised_words(middle)
        assert len(kept) / len(_CONTENT) <= _MAX_SOURCE_OVERLAP, (
            f"the {target!r} intermediate still holds English words {sorted(kept)!r}: {middle!r}"
        )

        back = translate.translate_text(
            Text=middle, SourceLanguageCode=target, TargetLanguageCode="en"
        )
        assert (back["SourceLanguageCode"], back["TargetLanguageCode"]) == (target, "en"), (
            f"back leg reported {back['SourceLanguageCode']!r} -> {back['TargetLanguageCode']!r}"
        )
        recovered = _CONTENT & {
            _SAME_AS.get(w, w) for w in _normalised_words(back["TranslatedText"])
        }
        share = len(recovered) / len(_CONTENT)
        assert share >= _MIN_RECOVERED, (
            f"en -> {target} -> en recovered {sorted(recovered)!r} ({share:.2f} < {_MIN_RECOVERED}) "
            f"from {middle!r}: {back['TranslatedText']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
