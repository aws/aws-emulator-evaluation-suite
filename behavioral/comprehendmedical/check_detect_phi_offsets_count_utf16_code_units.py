"""detect-phi-offsets-count-utf16-code-units."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "detect-phi-offsets-count-utf16-code-units"
GROUP = "offsets"
SERVICES = ["comprehendmedical"]

_PREFIX = "\U0001F3E5\U0001F4C5 "  # two astral symbols and a space
_BODY = "Admission note: John Doe was seen in clinic."


def _span(text, begin, end):
    """The substring of text between two UTF-16 code-unit offsets."""
    units = text.encode("utf-16-le")
    return units[2 * begin:2 * end].decode("utf-16-le")


def _name(answer):
    names = [e for e in answer["Entities"] if e["Type"] == "NAME"]
    assert len(names) == 1, f"expected one NAME entity, got {answer['Entities']!r}"
    return names[0]


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectPHI entity offsets count UTF-16 code units: after two astral symbols a name's offsets
    sit the prefix's UTF-16 length past the plain note's, and slicing the text by UTF-16 units returns the name.
    """
    cm = ctx.client("comprehendmedical")

    plain = _name(cm.detect_phi(Text=_BODY))
    assert plain["Text"] == "John Doe", f"plain note NAME text: {plain['Text']!r}"
    assert _BODY[plain["BeginOffset"]:plain["EndOffset"]] == "John Doe", (
        f"plain offsets {plain['BeginOffset']}..{plain['EndOffset']} slice "
        f"{_BODY[plain['BeginOffset']:plain['EndOffset']]!r}"
    )

    text = _PREFIX + _BODY
    shifted = _name(cm.detect_phi(Text=text))
    shift = len(_PREFIX.encode("utf-16-le")) // 2
    assert (shifted["BeginOffset"], shifted["EndOffset"]) == (
        plain["BeginOffset"] + shift, plain["EndOffset"] + shift
    ), (
        f"offsets after the prefix: {shifted['BeginOffset']}..{shifted['EndOffset']}, expected the "
        f"plain {plain['BeginOffset']}..{plain['EndOffset']} moved by {shift} UTF-16 units"
    )
    sliced = _span(text, shifted["BeginOffset"], shifted["EndOffset"])
    assert sliced == shifted["Text"] == "John Doe", (
        f"UTF-16 slice {sliced!r}, entity text {shifted['Text']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
