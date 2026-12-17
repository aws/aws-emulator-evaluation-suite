"""titan-text-binary-embedding-ranks-paraphrase-by-bit-agreement."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "titan-text-binary-embedding-ranks-paraphrase-by-bit-agreement"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
# A paraphrase agrees with its anchor on at least this share of bits more than a distractor does.
_MARGIN = 0.07

_TRIPLETS = (
    (
        "A kitten is sleeping on the sofa",
        "A small cat naps on the couch",
        "Quarterly tax filing deadlines",
    ),
    (
        "The train to the airport departs every twenty minutes",
        "Rail service to the terminal leaves three times an hour",
        "Mix the flour with two eggs and a pinch of salt",
    ),
    (
        "Water the tomato plants early in the morning",
        "Irrigate the vegetable garden at dawn",
        "The router firmware update failed to install",
    ),
)


def _binary(runtime, text: str, dimensions: int) -> list[int]:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps(
            {"inputText": text, "dimensions": dimensions, "embeddingTypes": ["binary"]}
        ).encode("utf-8"),
    )
    payload = json.loads(resp["body"].read())
    assert "embedding" not in payload, (
        f"a binary-only request still returned the float embedding field: {sorted(payload)!r}"
    )
    assert sorted(payload["embeddingsByType"]) == ["binary"], (
        f"a binary-only request returned embeddingsByType keys {sorted(payload['embeddingsByType'])!r}"
    )
    bits = payload["embeddingsByType"]["binary"]
    assert len(bits) == dimensions, (
        f"binary vector for {dimensions} dimensions had {len(bits)} entries"
    )
    assert set(bits) <= {0, 1}, f"binary vector held values {sorted(set(bits))!r}"
    return bits


def _agreement(a: list[int], b: list[int]) -> float:
    return sum(1 for x, y in zip(a, b, strict=True) if x == y) / len(a)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A binary-only Titan V2 request returns 0/1 vectors of the asked length and no float field, and
    a reworded sentence shares more bits with its source than an unrelated sentence does.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
    """
    runtime = ctx.client("bedrock-runtime")
    _binary(runtime, _TRIPLETS[0][0], 256)
    for anchor, paraphrase, distractor in _TRIPLETS:
        ba = _binary(runtime, anchor, 1024)
        near = _agreement(ba, _binary(runtime, paraphrase, 1024))
        far = _agreement(ba, _binary(runtime, distractor, 1024))
        assert near > far + _MARGIN, (
            f"bit agreement of {anchor!r} with {paraphrase!r} was {near:.4f}, not above its agreement "
            f"with {distractor!r} ({far:.4f}) by {_MARGIN}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
