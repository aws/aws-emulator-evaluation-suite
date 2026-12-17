"""converse-copies-a-word-that-appears-only-in-the-image."""

from __future__ import annotations

import io
import re

from PIL import Image, ImageDraw, ImageFont

from behavioral_harness import tags

CHECK = "converse-copies-a-word-that-appears-only-in-the-image"
GROUP = "image-understanding"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_QUESTION = "Which single word is printed in this picture? Reply with that word only."
_WORDS = ("OSPREY", "KESTREL")


def _word_png(word: str) -> bytes:
    """``word`` in black 96 px capitals of Pillow's built-in font, centred on a white 768 x 256."""
    font = ImageFont.load_default(size=96)
    canvas = Image.new("RGB", (768, 256), (255, 255, 255))
    ImageDraw.Draw(canvas).text((384, 128), word, fill=(0, 0, 0), font=font, anchor="mm")
    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    return buf.getvalue()


def _read(brt, png: bytes) -> tuple[str, dict]:
    """The reply's text and the whole response for one image-plus-question turn."""
    resp = brt.converse(
        modelId=_MODEL,
        messages=[
            {
                "role": "user",
                "content": [
                    {"image": {"format": "png", "source": {"bytes": png}}},
                    {"text": _QUESTION},
                ],
            }
        ],
        inferenceConfig={"maxTokens": 16, "temperature": 0.0},
    )
    blocks = resp["output"]["message"]["content"]
    return "".join(b["text"] for b in blocks if "text" in b), resp


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Converse copies text that exists only as pixels: each of two rendered words comes back in its
    own reply and never in the other's, while the request text names neither.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/modalities-image.html
    """
    brt = ctx.client("bedrock-runtime")
    for word in _WORDS:
        assert word not in _QUESTION.upper(), f"the question must not contain {word!r}"

    for word in _WORDS:
        other = next(w for w in _WORDS if w != word)
        text, resp = _read(brt, _word_png(word))
        tokens = set(re.findall(r"[A-Z]+", text.upper()))
        assert resp["stopReason"] == "end_turn", (
            f"a one-word answer should end its turn, stopReason was {resp['stopReason']!r}"
        )
        assert word in tokens, f"the image of {word!r} was read as {text!r}"
        assert other not in tokens, f"the image of {word!r} was read as {text!r}, naming {other!r}"
        assert resp["usage"]["outputTokens"] >= 1, f"no output tokens counted: {resp['usage']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
