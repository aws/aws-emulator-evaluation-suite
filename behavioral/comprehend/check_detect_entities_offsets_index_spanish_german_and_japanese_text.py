"""detect-entities-offsets-index-spanish-german-and-japanese-text."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "detect-entities-offsets-index-spanish-german-and-japanese-text"
GROUP = "entity-recognition"
SERVICES = ["comprehend"]

# Each text names one city; the Japanese one puts multibyte characters before it, so a UTF-8 byte
# offset would land somewhere else than a code-point offset.
_CASES = {
    "es": ("Jane Doe vive en Madrid desde hace muchos años con su familia.", "Madrid"),
    "de": ("John Doe wohnt seit vielen Jahren mit seiner Familie in Berlin.", "Berlin"),
    "ja": ("山田さんは家族と一緒に東京に長年住んでいます。", "東京"),
}


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectEntities in Spanish, German and Japanese returns spans whose BeginOffset and EndOffset
    index the request text in code points, not UTF-8 bytes, with the named city as a LOCATION at its
    exact position in each of the three languages.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/how-entities.html
    """
    comprehend = ctx.client("comprehend")
    for code, (text, city) in _CASES.items():
        entities = comprehend.detect_entities(Text=text, LanguageCode=code)["Entities"]
        assert entities, f"{code}: DetectEntities found no entities in {text!r}"
        for entity in entities:
            span = text[entity["BeginOffset"] : entity["EndOffset"]]
            assert span == entity["Text"], (
                f"{code}: offsets {entity['BeginOffset']}-{entity['EndOffset']} cut {span!r} from the "
                f"text, but the entity's Text is {entity['Text']!r}"
            )
        start = text.index(city)
        located = [
            (e["Type"], e["BeginOffset"], e["EndOffset"]) for e in entities if e["Text"] == city
        ]
        assert ("LOCATION", start, start + len(city)) in located, (
            f"{code}: expected {city!r} as LOCATION at {start}-{start + len(city)}, "
            f"got {located!r} among {entities!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
