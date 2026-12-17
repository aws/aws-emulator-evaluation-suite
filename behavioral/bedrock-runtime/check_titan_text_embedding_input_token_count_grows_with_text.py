"""titan-text-embedding-input-token-count-grows-with-text."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "titan-text-embedding-input-token-count-grows-with-text"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
_WORDS = ("orchard", "granite", "violin", "meadow", "copper", "lantern", "glacier", "pepper",
          "saddle", "harbour", "thimble", "walnut", "beacon", "quarry", "ribbon", "falcon")


def _count(runtime, text: str, **fields) -> int:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": text, **fields}).encode("utf-8"),
    )
    count = json.loads(resp["body"].read())["inputTextTokenCount"]
    assert isinstance(count, int) and count > 0, f"inputTextTokenCount for {text!r} was {count!r}"
    return count


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """inputTextTokenCount rises strictly as words are appended to the input, and depends on the
    text alone: changing dimensions, normalize or embeddingTypes leaves it unchanged.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
    """
    runtime = ctx.client("bedrock-runtime")
    counts = [_count(runtime, " ".join(_WORDS[:n])) for n in (1, 2, 4, 8, 16)]
    assert all(a < b for a, b in zip(counts, counts[1:])), (
        f"token counts for 1, 2, 4, 8 and 16 words were {counts!r}, not strictly increasing"
    )

    sentence = " ".join(_WORDS[:8])
    variants = {
        "dimensions=256": _count(runtime, sentence, dimensions=256),
        "normalize=false": _count(runtime, sentence, normalize=False),
        "embeddingTypes=binary": _count(runtime, sentence, embeddingTypes=["binary"]),
    }
    assert set(variants.values()) == {counts[3]}, (
        f"8-word input counted {counts[3]} tokens by default but {variants!r} with other options"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
