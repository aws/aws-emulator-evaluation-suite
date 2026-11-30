"""invoke-model-response-stream-embedding-model-unsupported-rejected."""
from __future__ import annotations

import json
import math

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-model-response-stream-embedding-model-unsupported-rejected"
GROUP = "streaming"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
_DIMENSIONS = 256
_BODY = json.dumps({"inputText": "lantern", "dimensions": _DIMENSIONS, "normalize": True})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeModelWithResponseStream refuses an embedding model with ValidationException "The model
    is unsupported for streaming.", while InvokeModel serves the identical body as a unit vector."""
    rt = ctx.client("bedrock-runtime")

    served = json.loads(
        rt.invoke_model(modelId=_MODEL, body=_BODY, contentType="application/json")["body"].read()
    )
    vector = served["embedding"]
    assert len(vector) == _DIMENSIONS, f"expected {_DIMENSIONS} dimensions, got {len(vector)}"
    norm = math.sqrt(sum(x * x for x in vector))
    assert abs(norm - 1.0) < 1e-3, f"normalize=true should give a unit vector, norm was {norm!r}"
    assert served["inputTextTokenCount"] >= 1, f"no input tokens counted: {served!r}"

    try:
        response = rt.invoke_model_with_response_stream(
            modelId=_MODEL, body=_BODY, contentType="application/json"
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        response["body"].close()
        raise AssertionError("an embedding model opened a response stream instead of being refused")
    assert got == ("ValidationException", "The model is unsupported for streaming."), (
        f"expected ('ValidationException', 'The model is unsupported for streaming.'), got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
