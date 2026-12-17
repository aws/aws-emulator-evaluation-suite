"""converse-stream-text-bytes-declared-pdf-end-in-validation-event-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-stream-text-bytes-declared-pdf-end-in-validation-event-rejected"
GROUP = "stream-validation"
SERVICES = ["bedrock-runtime"]

NOVA = "amazon.nova-lite-v1:0"
NOTE = b"Inventory note: the north shelf holds twelve blue jars and three green bowls.\n"
ASK = "How many blue jars does the note list? Reply with a number only."


def _messages(declared: str) -> list:
    return [{
        "role": "user",
        "content": [
            {"document": {"format": declared, "name": "inventory note",
                          "source": {"bytes": NOTE}}},
            {"text": ASK},
        ],
    }]


def _stream(rt, declared: str):
    """(HTTP status, event names in order, text deltas, in-stream (code, message) or None)."""
    reply = rt.converse_stream(
        modelId=NOVA, messages=_messages(declared), inferenceConfig={"maxTokens": 12}
    )
    status = reply["ResponseMetadata"]["HTTPStatusCode"]
    names: list = []
    texts: list = []
    try:
        for event in reply["stream"]:
            names.extend(event)
            if "contentBlockDelta" in event:
                texts.append(event["contentBlockDelta"]["delta"].get("text", ""))
    except ClientError as exc:
        return status, names, texts, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return status, names, texts, None


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ConverseStream refuses plain-text document bytes declared as pdf with a validationException
    on the stream before any model output, while the same bytes declared txt stream a full answer.
    """
    rt = ctx.client("bedrock-runtime")

    status, names, texts, error = _stream(rt, "txt")
    assert status == 200, f"the txt document opened with HTTP {status!r}"
    assert error is None, f"the txt document's stream ended with {error!r}"
    assert names[0] == "messageStart", f"the txt stream began with {names[:1]!r}"
    assert names[-2:] == ["messageStop", "metadata"], f"the txt stream ended with {names[-2:]!r}"
    assert "".join(texts).strip(), f"the txt document drew no streamed text: {names!r}"

    status, names, texts, error = _stream(rt, "pdf")
    expected = (
        "validationException",
        "The model returned the following errors: The detected file MIME type text/plain does not "
        "match the expected type application/pdf. Reformat your input and try again.",
    )
    assert status == 200, f"the mislabelled document was refused with HTTP {status!r}"
    assert error == expected, f"the mislabelled document's stream ended with {error!r}"
    assert texts == [] and "contentBlockDelta" not in names, (
        f"model output streamed before the refusal: {names!r}"
    )
    assert "messageStop" not in names and "metadata" not in names, (
        f"the refused stream still delivered a finished message: {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
