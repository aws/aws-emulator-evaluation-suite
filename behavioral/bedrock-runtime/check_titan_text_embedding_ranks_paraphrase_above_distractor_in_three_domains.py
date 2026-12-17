"""titan-text-embedding-ranks-paraphrase-above-distractor-in-three-domains."""

from __future__ import annotations

import json
import math

from behavioral_harness import tags

CHECK = "titan-text-embedding-ranks-paraphrase-above-distractor-in-three-domains"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
# A paraphrase's cosine to its anchor exceeds a distractor's by at least this margin.
_MARGIN = 0.15

# (anchor, paraphrase sharing no content word with it, unrelated distractor)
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


def _vector(runtime, text: str, dimensions: int) -> list[float]:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": text, "dimensions": dimensions}).encode("utf-8"),
    )
    vec = json.loads(resp["body"].read())["embedding"]
    assert len(vec) == dimensions, f"asked for {dimensions} dimensions, got a vector of {len(vec)}"
    return vec


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Titan Text Embeddings V2 places a reworded sentence closer to its source than an unrelated one,
    by a clear cosine margin, in three subject areas and at 256 and 1024 dimensions alike.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/titan-embedding-models.html
    """
    runtime = ctx.client("bedrock-runtime")
    for dimensions in (256, 1024):
        for anchor, paraphrase, distractor in _TRIPLETS:
            va = _vector(runtime, anchor, dimensions)
            vp = _vector(runtime, paraphrase, dimensions)
            vd = _vector(runtime, distractor, dimensions)
            near = _cosine(va, vp)
            far = _cosine(va, vd)
            assert near > far + _MARGIN, (
                f"at {dimensions} dimensions, cos({anchor!r}, {paraphrase!r}) = {near:.4f} does not "
                f"exceed cos(anchor, {distractor!r}) = {far:.4f} by {_MARGIN}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
