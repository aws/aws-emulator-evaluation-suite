"""detect-entities-offsets-count-code-points-in-multibyte-text."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "detect-entities-offsets-count-code-points-in-multibyte-text"
GROUP = "offsets"
SERVICES = ["comprehend"]

# Emoji outside the Basic Multilingual Plane and accented letters precede the entities, so
# code-point, UTF-16 and UTF-8 offsets of every later character all differ.
_NOTE = "🎉🎉 Grüße und schöne Tage! Maria Lopez moved to Seattle last spring."


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectEntities reports BeginOffset and EndOffset in Unicode code points, so a person and a
    city that follow emoji and accented letters slice out of the text exactly at their offsets.
    """
    comprehend = ctx.client("comprehend")
    answer = comprehend.detect_entities(Text=_NOTE, LanguageCode="en")

    found = {}
    for entity in answer["Entities"]:
        span = _NOTE[entity["BeginOffset"] : entity["EndOffset"]]
        assert span == entity["Text"], (
            f"entity {entity['Text']!r} has offsets {entity['BeginOffset']}-{entity['EndOffset']}, "
            f"which slice {span!r} out of the code points of the text"
        )
        found[entity["Text"]] = entity

    for name, kind in (("Maria Lopez", "PERSON"), ("Seattle", "LOCATION")):
        entity = found.get(name)
        assert entity is not None, f"{name!r} was not detected; entities were {sorted(found)!r}"
        assert entity["Type"] == kind, f"{name!r} was typed {entity['Type']!r}, expected {kind!r}"
        start = _NOTE.index(name)
        utf16_start = len(_NOTE[:start].encode("utf-16-le")) // 2
        utf8_start = len(_NOTE[:start].encode("utf-8"))
        assert (entity["BeginOffset"], entity["EndOffset"]) == (start, start + len(name)), (
            f"{name!r} was placed at {entity['BeginOffset']}-{entity['EndOffset']}; code points give "
            f"{start}-{start + len(name)}, UTF-16 units {utf16_start}, UTF-8 bytes {utf8_start}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
