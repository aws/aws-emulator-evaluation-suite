"""detect-phi-lone-surrogate-invalid-encoding-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-phi-lone-surrogate-invalid-encoding-rejected"
GROUP = "input-encoding"
SERVICES = ["comprehendmedical"]

_NOTE = "Admission note {mark}: John Doe was seen in clinic."


def _refusal(call):
    """Return (code, message) of the ClientError call raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"DetectPHI accepted text holding an unpaired surrogate: {str(answer)[:300]}")


def _names(answer):
    return [e["Text"] for e in answer["Entities"] if e["Type"] == "NAME"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectPHI refuses text holding an unpaired UTF-16 surrogate with InvalidEncodingException,
    while the same note with a complete surrogate pair in that spot is analysed and its name found.
    """
    cm = ctx.client("comprehendmedical")

    paired = cm.detect_phi(Text=_NOTE.format(mark="\U0001F4CB"))
    assert any(n.startswith("John") for n in _names(paired)), (
        f"NAME entities for the well-formed note: {_names(paired)!r}"
    )

    got = _refusal(lambda: cm.detect_phi(Text=_NOTE.format(mark="\ud83d")))
    want = ("InvalidEncodingException", "Please provide a valid utf-8 encoded text.")
    assert got == want, f"unpaired high surrogate: expected {want!r}, got {got!r}"

    got = _refusal(lambda: cm.detect_phi(Text=_NOTE.format(mark="\udccb")))
    assert got == want, f"unpaired low surrogate: expected {want!r}, got {got!r}"

    again = cm.detect_phi(Text=_NOTE.format(mark="\U0001F4CB"))
    assert any(n.startswith("John") for n in _names(again)), (
        f"NAME entities after the refusals: {_names(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
