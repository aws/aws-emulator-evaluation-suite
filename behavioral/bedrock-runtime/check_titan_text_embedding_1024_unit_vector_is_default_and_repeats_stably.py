"""titan-text-embedding-1024-unit-vector-is-default-and-repeats-stably."""
from __future__ import annotations

import json
import math

from behavioral_harness import tags

CHECK = "titan-text-embedding-1024-unit-vector-is-default-and-repeats-stably"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
_TEXT = "Lighthouse keepers logged the fog horn schedule by hand"
_SAME = 0.9999


def _embed(runtime, **fields) -> dict:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": _TEXT, **fields}).encode("utf-8"),
    )
    return json.loads(resp["body"].read())


def _norm(vec: list[float]) -> float:
    return math.sqrt(sum(x * x for x in vec))


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b)) / (_norm(a) * _norm(b))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """dimensions=1024 with normalize=true yields a 1024-value unit float vector mirrored in
    embeddingsByType.float; omitting both options gives that vector, and repeating it does too
    (cosine above 0.9999).

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
    """
    runtime = ctx.client("bedrock-runtime")

    payload = _embed(runtime, dimensions=1024, normalize=True)
    explicit = payload["embedding"]
    assert len(explicit) == 1024, f"dimensions=1024 returned {len(explicit)} values"
    assert all(isinstance(x, float) for x in explicit), (
        f"dimensions=1024 returned non-float entries: {sorted({type(x).__name__ for x in explicit})!r}"
    )
    assert abs(_norm(explicit) - 1.0) < 1e-3, f"normalize=true gave norm {_norm(explicit)!r}"
    assert sorted(payload["embeddingsByType"]) == ["float"], (
        f"embeddingsByType keys without embeddingTypes were {sorted(payload['embeddingsByType'])!r}"
    )
    assert payload["embeddingsByType"]["float"] == explicit, (
        "embeddingsByType.float differs from embedding in the same response"
    )

    defaulted = _embed(runtime)["embedding"]
    assert len(defaulted) == 1024, f"omitting dimensions gave {len(defaulted)} values, expected 1024"
    similarity = _cosine(defaulted, explicit)
    assert similarity > _SAME, (
        f"omitting dimensions and normalize gave cosine {similarity!r} with the explicit 1024 vector, "
        f"expected above {_SAME}"
    )

    repeat = _embed(runtime, dimensions=1024, normalize=True)["embedding"]
    assert len(repeat) == 1024, f"the repeated request returned {len(repeat)} values"
    similarity = _cosine(repeat, explicit)
    assert similarity > _SAME, (
        f"repeating the dimensions=1024 request gave cosine {similarity!r}, expected above {_SAME}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
