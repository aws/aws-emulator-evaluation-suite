"""converse-png-bytes-declared-as-jpeg-rejected."""

from __future__ import annotations

import io

from botocore.exceptions import ClientError
from PIL import Image, ImageDraw

from behavioral_harness import tags

CHECK = "converse-png-bytes-declared-as-jpeg-rejected"
GROUP = "image-understanding"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_MISMATCH = (
    "The model returned the following errors: The detected file MIME type image/png does not match the expected type image/jpeg. "
    "Reformat your input and try again."
)


def _square_png() -> bytes:
    """A 256 x 256 white PNG with one green square in the middle."""
    img = Image.new("RGB", (256, 256), (255, 255, 255))
    ImageDraw.Draw(img).rectangle((64, 64, 192, 192), fill=(30, 160, 60))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _turn(brt, fmt: str, png: bytes) -> dict:
    """One Converse turn sending ``png`` labelled as ``fmt`` with a short question."""
    return brt.converse(
        modelId=_MODEL,
        messages=[
            {
                "role": "user",
                "content": [
                    {"image": {"format": fmt, "source": {"bytes": png}}},
                    {"text": "Describe the picture in five words."},
                ],
            }
        ],
        inferenceConfig={"maxTokens": 32, "temperature": 0.0},
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Converse checks an image block's declared format against its bytes: PNG bytes labelled jpeg
    are refused with a ValidationException naming both MIME types, and labelled png are answered.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    brt = ctx.client("bedrock-runtime")
    png = _square_png()
    assert png[:8] == b"\x89PNG\r\n\x1a\n", f"rendered bytes are not a PNG: {png[:8]!r}"

    control = _turn(brt, "png", png)
    text = "".join(b.get("text", "") for b in control["output"]["message"]["content"])
    assert text.strip(), f"the correctly labelled image got no text back: {control['output']!r}"
    assert control["usage"]["outputTokens"] >= 1, f"no output tokens: {control['usage']!r}"

    got = _refusal(lambda: _turn(brt, "jpeg", png))
    assert got == ("ValidationException", _MISMATCH), f"mislabelled image gave {got!r}"

    again = _turn(brt, "png", png)
    assert again["stopReason"] in ("end_turn", "max_tokens"), (
        f"the restored label should be answered, stopReason was {again['stopReason']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
