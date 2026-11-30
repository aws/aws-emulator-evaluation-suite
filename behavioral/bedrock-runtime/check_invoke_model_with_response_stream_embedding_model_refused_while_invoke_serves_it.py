"""invoke-model-with-response-stream-embedding-model-refused-while-invoke-serves-it."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-with-response-stream-embedding-model-refused-while-invoke-serves-it"
GROUP = "streaming-validation"
SERVICES = ["bedrock-runtime"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_NO_STREAMING = "The model is unsupported for streaming."


def _embed_body(dimensions: int) -> bytes:
    return json.dumps(
        {"inputText": "tide tables for a small harbour", "dimensions": dimensions, "normalize": True}
    ).encode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a refused stream; an accepted stream raises, naming what it delivered."""
    delivered = []
    try:
        resp = fn()
        for event in resp["body"]:
            delivered.append(sorted(event))
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the streamed invocation was accepted and delivered {delivered!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Titan Text Embeddings V2 answers InvokeModel with a vector of the requested dimension, while
    InvokeModelWithResponseStream refuses the identical request because the model does not stream.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
    """
    brt = ctx.client("bedrock-runtime")

    for dimensions in (256, 512):
        resp = brt.invoke_model(
            modelId=_EMBEDDER, body=_embed_body(dimensions),
            contentType="application/json", accept="application/json",
        )
        payload = json.loads(resp["body"].read())
        vector = payload["embedding"]
        assert len(vector) == dimensions, (
            f"InvokeModel asked for {dimensions} dimensions and returned {len(vector)}"
        )
        # normalize=true promises a unit vector.
        norm = sum(v * v for v in vector) ** 0.5
        assert abs(norm - 1.0) < 1e-3, f"a normalized {dimensions}-d embedding had norm {norm!r}"

    code, message = _refusal(
        lambda: brt.invoke_model_with_response_stream(
            modelId=_EMBEDDER, body=_embed_body(256),
            contentType="application/json", accept="application/json",
        )
    )
    assert (code, message) == ("ValidationException", _NO_STREAMING), (
        f"streaming an embedding model was refused as {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
