"""detect-entities-v2-lone-surrogate-text-rejected."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "detect-entities-v2-lone-surrogate-text-rejected"
GROUP = "validation"
SERVICES = ["comprehendmedical"]

_NOTE = "Patient reports a fever and a dry cough since Monday."


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _conditions(answer) -> set[str]:
    return {e["Text"].lower() for e in answer["Entities"] if e["Category"] == "MEDICAL_CONDITION"}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DetectEntitiesV2 refuses text holding an unpaired UTF-16 surrogate as invalid UTF-8, while
    the same note with a well-formed surrogate pair (an emoji) is analysed normally.

    Reference: https://docs.aws.amazon.com/comprehend-medical/latest/api/API_DetectEntitiesV2.html
    """
    cm = ctx.client("comprehendmedical")

    plain = cm.detect_entities_v2(Text=_NOTE)
    assert "fever" in _conditions(plain), (
        f"the plain note yielded medical conditions {sorted(_conditions(plain))!r}, no 'fever'"
    )

    # U+1F642 lies outside the BMP, so JSON carries it as an escaped surrogate pair.
    with_pair = _NOTE.replace("fever", "fever \U0001f642")
    paired = cm.detect_entities_v2(Text=with_pair)
    assert "fever" in _conditions(paired), (
        f"the note with an emoji yielded conditions {sorted(_conditions(paired))!r}, no 'fever'"
    )

    # Only the high half of the pair: no UTF-8 encoding exists for it.
    lone = _NOTE.replace("fever", "fever \ud83d")
    got = _refusal(lambda: cm.detect_entities_v2(Text=lone))
    expected = ("InvalidEncodingException", "Please provide a valid utf-8 encoded text.")
    assert got == expected, f"a lone surrogate was refused with {got!r}, expected {expected!r}"

    again = cm.detect_entities_v2(Text=_NOTE)
    assert _conditions(again) == _conditions(plain), (
        f"after the refusal the plain note yielded {sorted(_conditions(again))!r}, "
        f"first {sorted(_conditions(plain))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
