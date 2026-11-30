"""infer-snomedct-character-count-and-offsets-in-utf16-units."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "infer-snomedct-character-count-and-offsets-in-utf16-units"
GROUP = "offsets"
SERVICES = ["comprehendmedical"]

_TEXT = "\U0001F321 Patient has a high fever today."


def _units(text):
    return len(text.encode("utf-16-le")) // 2


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """InferSNOMEDCT reports OriginalTextCharacters and entity offsets in UTF-16 code units, so an
    astral symbol counts twice and the offsets slice the UTF-16 form of the text to the entity.
    """
    cm = ctx.client("comprehendmedical")
    answer = cm.infer_snomedct(Text=_TEXT)

    counted = answer["Characters"]["OriginalTextCharacters"]
    assert counted == _units(_TEXT), (
        f"OriginalTextCharacters {counted!r}; the text has {_units(_TEXT)} UTF-16 units "
        f"and {len(_TEXT)} code points"
    )

    fevers = [e for e in answer["Entities"] if e["Text"].lower() == "fever"]
    assert len(fevers) == 1, f"expected one fever entity, got {answer['Entities']!r}"
    fever = fevers[0]
    begin, end = fever["BeginOffset"], fever["EndOffset"]
    utf16 = _TEXT.encode("utf-16-le")
    assert utf16[2 * begin:2 * end].decode("utf-16-le") == fever["Text"], (
        f"offsets {begin}..{end} slice {utf16[2 * begin:2 * end].decode('utf-16-le', 'replace')!r} "
        f"from the UTF-16 text, entity text {fever['Text']!r}"
    )
    assert begin == _TEXT.index("fever") + 1, (
        f"BeginOffset {begin}; code-point index of fever is {_TEXT.index('fever')}"
    )
    assert fever["Category"] == "MEDICAL_CONDITION", f"fever category {fever['Category']!r}"
    assert fever["SNOMEDCTConcepts"], f"fever carries no SNOMED CT concepts: {fever!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
