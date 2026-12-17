"""converse-stream-png-bytes-declared-jpeg-end-in-validation-event-rejected."""
from __future__ import annotations

import struct
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-stream-png-bytes-declared-jpeg-end-in-validation-event-rejected"
GROUP = "stream-validation"
SERVICES = ["bedrock-runtime"]

NOVA = "amazon.nova-lite-v1:0"
QUESTION = "Which single colour fills this picture? Answer in one word."
DECLARED_WRONG = "jpeg"


def _red_png(width: int, height: int) -> bytes:
    """An 8-bit truecolour PNG whose every pixel is pure red."""

    def section(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    scanline = b"\x00" + b"\xff\x00\x00" * width
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + section(b"IHDR", ihdr)
        + section(b"IDAT", zlib.compress(scanline * height, 9))
        + section(b"IEND", b"")
    )


def _turn(image: bytes, declared: str) -> list:
    return [{
        "role": "user",
        "content": [
            {"image": {"format": declared, "source": {"bytes": image}}},
            {"text": QUESTION},
        ],
    }]


def _consume(rt, image: bytes, declared: str):
    """(HTTP status, event names in order, streamed text deltas, in-stream (code, message) or None)."""
    reply = rt.converse_stream(
        modelId=NOVA, messages=_turn(image, declared), inferenceConfig={"maxTokens": 10}
    )
    status = reply["ResponseMetadata"]["HTTPStatusCode"]
    names: list = []
    deltas: list = []
    try:
        for event in reply["stream"]:
            names.extend(event)
            if "contentBlockDelta" in event:
                deltas.append(event["contentBlockDelta"]["delta"].get("text", ""))
    except ClientError as exc:
        return status, names, deltas, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return status, names, deltas, None


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ConverseStream opens a 200 stream for PNG bytes declared as jpeg, then ends it with a single
    validationException event naming both MIME types before any model output; the same bytes
    declared png stream a complete answer.
    """
    rt = ctx.client("bedrock-runtime")
    picture = _red_png(8, 8)
    assert picture[:8] == b"\x89PNG\r\n\x1a\n", "the built picture does not carry the PNG signature"

    status, names, deltas, error = _consume(rt, picture, "png")
    assert status == 200, f"the correctly declared picture opened with HTTP {status!r}"
    assert error is None, f"the correctly declared picture's stream ended with {error!r}"
    assert names[0] == "messageStart", f"the stream began with {names[:1]!r}, not messageStart"
    assert names[-2:] == ["messageStop", "metadata"], f"the stream ended with {names[-2:]!r}"
    assert "".join(deltas).strip(), f"the correctly declared picture streamed no text: {names!r}"

    status, names, deltas, error = _consume(rt, picture, DECLARED_WRONG)
    expected = (
        "validationException",
        "The model returned the following errors: "
        f"The detected file MIME type image/png does not match the expected type "
        f"image/{DECLARED_WRONG}. Reformat your input and try again.",
    )
    assert status == 200, f"the mislabelled picture was refused with HTTP {status!r}, not in-stream"
    assert error == expected, f"the mislabelled picture's stream ended with {error!r}, not {expected!r}"
    assert deltas == [] and "contentBlockDelta" not in names, (
        f"model output streamed before the refusal: {names!r}"
    )
    assert "messageStop" not in names and "metadata" not in names, (
        f"the refused stream still delivered a finished message: {names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
