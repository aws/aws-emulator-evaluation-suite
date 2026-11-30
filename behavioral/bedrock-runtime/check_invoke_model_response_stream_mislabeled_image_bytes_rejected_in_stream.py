"""invoke-model-response-stream-mislabeled-image-bytes-rejected-in-stream."""
from __future__ import annotations

import base64
import json
import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-response-stream-mislabeled-image-bytes-rejected-in-stream"
GROUP = "streaming"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_NOT_AN_IMAGE = b"plain words, not pixels"
_MISMATCH = (
    "The detected file MIME type text/plain does not match the expected type image/png. "
    "Reformat your input and try again."
)


def _png(side: int) -> bytes:
    """A solid grey ``side`` x ``side`` 8-bit greyscale PNG, built from its chunks."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", side, side, 8, 0, 0, 0, 0)
    rows = b"".join(b"\x00" + b"\x80" * side for _ in range(side))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def _body(image: bytes) -> str:
    return json.dumps({
        "messages": [{
            "role": "user",
            "content": [
                {"image": {"format": "png", "source": {"bytes": base64.b64encode(image).decode()}}},
                {"text": "Name the colour of this image in one word."},
            ],
        }],
        "inferenceConfig": {"max_new_tokens": 8},
    })


def _drain(rt, body: str):
    """(event kinds in order, the in-stream error as (code, message) or None)."""
    response = rt.invoke_model_with_response_stream(
        modelId=_MODEL, body=body, contentType="application/json", accept="application/json"
    )
    kinds = []
    try:
        for event in response["body"]:
            kinds.extend(event)
    except ClientError as exc:
        return kinds, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return kinds, None


def _payloads(rt, body: str):
    """The decoded chunk payloads of a stream that ends without an error."""
    response = rt.invoke_model_with_response_stream(
        modelId=_MODEL, body=body, contentType="application/json", accept="application/json"
    )
    return [json.loads(e["chunk"]["bytes"]) for e in response["body"] if "chunk" in e]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A streamed Nova request whose png-labelled image bytes are text is accepted, then ends with a
    validationException event naming the detected MIME type before any chunk; a real png streams."""
    rt = ctx.client("bedrock-runtime")

    good = _payloads(rt, _body(_png(16)))
    stops = [p["messageStop"]["stopReason"] for p in good if "messageStop" in p]
    assert len(stops) == 1, f"the real png's stream should carry one messageStop, got {stops!r}"
    assert stops[0] in ("end_turn", "max_tokens"), f"unexpected stopReason {stops[0]!r}"
    text = "".join(
        p["contentBlockDelta"]["delta"].get("text", "") for p in good if "contentBlockDelta" in p
    )
    assert text.strip(), f"the real png's stream carried no generated text: {good!r}"

    kinds, error = _drain(rt, _body(_NOT_AN_IMAGE))
    assert error == ("validationException", _MISMATCH), (
        f"expected the stream to end with ('validationException', {_MISMATCH!r}), got {error!r}"
    )
    assert "chunk" not in kinds, f"model output was streamed before the refusal: {kinds!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
