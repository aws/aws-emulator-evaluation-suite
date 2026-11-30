"""infer-snomedct-text-over-5000-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infer-snomedct-text-over-5000-characters-rejected"
GROUP = "text-size"
SERVICES = ["comprehendmedical"]

_LIMIT = 5000
_SENTENCE = "The patient describes a persistent cough with fever for three days. "


def _note(length):
    """A clinical note of exactly `length` characters, built from one repeated sentence."""
    text = (_SENTENCE * (length // len(_SENTENCE) + 1))[:length]
    assert len(text) == length, f"note is {len(text)} characters, wanted {length}"
    return text


def _refusal(call):
    """Return (code, message) of the ClientError call raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"InferSNOMEDCT accepted {_LIMIT + 1} characters: {str(answer)[:300]}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InferSNOMEDCT analyses a note of exactly 5000 characters and refuses one of 5001 with
    TextSizeLimitExceededException.
    """
    cm = ctx.client("comprehendmedical")

    at_limit = cm.infer_snomedct(Text=_note(_LIMIT))
    counted = at_limit["Characters"]["OriginalTextCharacters"]
    assert counted == _LIMIT, f"OriginalTextCharacters for a {_LIMIT}-character note: {counted!r}"
    found = {e["Text"].lower() for e in at_limit["Entities"]}
    assert "fever" in found, f"no fever entity in the {_LIMIT}-character note; entities {sorted(found)!r}"

    got = _refusal(lambda: cm.infer_snomedct(Text=_note(_LIMIT + 1)))
    want = (
        "TextSizeLimitExceededException",
        "1 validation error detected: Value at 'text' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}",
    )
    assert got == want, f"{_LIMIT + 1} characters: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
