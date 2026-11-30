"""batch-detect-entities-empty-entry-refuses-whole-batch."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-entities-empty-entry-refuses-whole-batch"
GROUP = "batch"
SERVICES = ["comprehend"]

_TRIP = "Ana Ribeiro flew from Lisbon to Oslo on Tuesday."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the batch was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A zero-length entry refuses the whole BatchDetectEntities request with a validation error,
    while a whitespace-only entry in the same slot is accepted with no entities and no ErrorList row.
    """
    # The SDK would refuse the empty entry locally; the service's own answer is what is graded.
    comprehend = ctx.client("comprehend", config=Config(parameter_validation=False))

    refused = _refusal(lambda: comprehend.batch_detect_entities(TextList=[_TRIP, ""], LanguageCode="en"))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'textList' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length greater than or equal to 1]",
    )
    assert refused == expected, f"a batch holding an empty entry was refused with {refused!r}"

    documents = [_TRIP, "   "]
    answer = comprehend.batch_detect_entities(TextList=documents, LanguageCode="en")
    assert answer["ErrorList"] == [], f"the whitespace entry produced entry errors: {answer['ErrorList']!r}"
    by_index = {item["Index"]: item["Entities"] for item in answer["ResultList"]}
    assert sorted(by_index) == [0, 1], f"the batch answered indexes {sorted(by_index)!r}, expected [0, 1]"
    assert by_index[1] == [], f"the whitespace-only entry returned entities {by_index[1]!r}"

    found = {}
    for entity in by_index[0]:
        span = _TRIP[entity["BeginOffset"] : entity["EndOffset"]]
        assert span == entity["Text"], (
            f"entity {entity['Text']!r} has offsets {entity['BeginOffset']}-{entity['EndOffset']}, "
            f"which slice {span!r}"
        )
        found[entity["Text"]] = entity["Type"]
    for city in ("Lisbon", "Oslo"):
        assert found.get(city) == "LOCATION", f"{city!r} was not a LOCATION entity; entities were {found!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
