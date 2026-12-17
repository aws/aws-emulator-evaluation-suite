"""converse-names-the-colour-of-a-shape-seen-only-in-the-image."""

from __future__ import annotations

import io
import re

from PIL import Image, ImageDraw

from behavioral_harness import tags

CHECK = "converse-names-the-colour-of-a-shape-seen-only-in-the-image"
GROUP = "image-understanding"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.nova-lite-v1:0"
_QUESTION = "What colour is the shape? Answer with one word."
_FILLS = {"red": (220, 20, 20), "blue": (20, 40, 220)}


def _disc_png(fill: tuple[int, int, int]) -> bytes:
    """A 512 x 512 white PNG holding one filled disc of ``fill`` at its centre."""
    img = Image.new("RGB", (512, 512), (255, 255, 255))
    ImageDraw.Draw(img).ellipse((96, 96, 416, 416), fill=fill)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _ask(brt, png: bytes) -> tuple[str, dict]:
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
    """Converse answers a colour question from the pixels of an attached image: a red disc is named
    red and an otherwise identical blue disc blue, and neither colour appears in the request text.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/conversation-inference.html
    """
    brt = ctx.client("bedrock-runtime")
    for name in _FILLS:
        assert name not in _QUESTION.lower(), f"the question must not name {name!r}"

    for name, fill in _FILLS.items():
        other = next(o for o in _FILLS if o != name)
        text, resp = _ask(brt, _disc_png(fill))
        words = set(re.findall(r"[a-z]+", text.lower()))
        assert resp["output"]["message"]["role"] == "assistant", (
            f"reply role was {resp['output']['message']['role']!r}, expected 'assistant'"
        )
        assert resp["stopReason"] == "end_turn", (
            f"a one-word answer should end its turn, stopReason was {resp['stopReason']!r}"
        )
        assert name in words, (
            f"the {name} disc was described as {text!r}, which never says {name!r}"
        )
        assert other not in words, f"the {name} disc was described as {text!r}, naming {other!r}"
        usage = resp["usage"]
        assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
            f"usage does not add up: {usage!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
