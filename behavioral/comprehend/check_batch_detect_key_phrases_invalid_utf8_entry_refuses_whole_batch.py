"""batch-detect-key-phrases-invalid-utf8-entry-refuses-whole-batch."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-detect-key-phrases-invalid-utf8-entry-refuses-whole-batch"
GROUP = "batch"
SERVICES = ["comprehend"]

_FERRY = "The harbour ferry leaves Bergen every morning at seven."
_REPAIRED = "The cargo manifest lists twelve crates of fresh salmon."
# A lone high surrogate has no UTF-8 encoding, so this entry is not valid UTF-8 text.
_BROKEN = "The cargo manifest lists \ud800 crates of fresh salmon."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the batch was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """One entry that is not valid UTF-8 refuses the whole BatchDetectKeyPhrases request instead of
    becoming an ErrorList row; repaired, the same batch answers both indexes with key phrases that
    slice their own document.
    """
    comprehend = ctx.client("comprehend", config=Config(parameter_validation=False))

    refused = _refusal(
        lambda: comprehend.batch_detect_key_phrases(TextList=[_FERRY, _BROKEN], LanguageCode="en")
    )
    assert refused == ("InvalidRequestException", "Please provide a valid utf-8 encoded text."), (
        f"a batch holding a non-UTF-8 entry was refused with {refused!r}"
    )

    documents = [_FERRY, _REPAIRED]
    answer = comprehend.batch_detect_key_phrases(TextList=documents, LanguageCode="en")
    assert answer["ErrorList"] == [], f"the repaired batch reported entry errors: {answer['ErrorList']!r}"
    indexes = [item["Index"] for item in answer["ResultList"]]
    assert indexes == [0, 1], f"the repaired batch answered indexes {indexes!r}, expected [0, 1]"
    for item in answer["ResultList"]:
        source = documents[item["Index"]]
        phrases = item["KeyPhrases"]
        assert phrases, f"entry {item['Index']} ({source!r}) returned no key phrases"
        for phrase in phrases:
            span = source[phrase["BeginOffset"] : phrase["EndOffset"]]
            assert span == phrase["Text"], (
                f"entry {item['Index']}: phrase {phrase['Text']!r} has offsets "
                f"{phrase['BeginOffset']}-{phrase['EndOffset']}, which slice {span!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
