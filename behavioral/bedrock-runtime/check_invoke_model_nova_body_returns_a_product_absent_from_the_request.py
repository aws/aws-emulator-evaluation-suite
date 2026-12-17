"""invoke-model-nova-body-returns-a-product-absent-from-the-request."""

from __future__ import annotations

import json
import re

from behavioral_harness import tags

CHECK = "invoke-model-nova-body-returns-a-product-absent-from-the-request"
GROUP = "computed-output"
SERVICES = ["bedrock-runtime"]

# The request and response body is the model provider's native schema, so the model is pinned.
MODEL_ID = "amazon.nova-lite-v1:0"
_LEFT, _RIGHT = 37, 43


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """InvokeModel with a Nova messages body returns the product of two numbers in its native
    response body, a value the request body never carries, with usage that sums.

    Reference: https://docs.aws.amazon.com/nova/latest/userguide/complete-request-schema-response.html
    """
    rt = ctx.client("bedrock-runtime")
    product = str(_LEFT * _RIGHT)
    body = json.dumps(
        {
            "messages": [
                {
                    "role": "user",
                    "content": [{"text": f"Compute {_LEFT}*{_RIGHT}. Answer with digits only."}],
                }
            ],
            "inferenceConfig": {"maxTokens": 64, "temperature": 0.0},
        }
    ).encode()
    assert product.encode() not in body, (
        f"precondition: the product {product!r} must not appear in the request body {body!r}"
    )

    resp = rt.invoke_model(
        modelId=MODEL_ID, body=body, contentType="application/json", accept="application/json"
    )
    assert resp["contentType"] == "application/json", (
        f"the response contentType must be 'application/json'; got {resp['contentType']!r}"
    )
    out = json.loads(resp["body"].read())

    assert out["stopReason"] == "end_turn", (
        f"a short digits-only answer within 64 tokens must end with stopReason 'end_turn'; "
        f"got {out['stopReason']!r}"
    )
    message = out["output"]["message"]
    assert message["role"] == "assistant", (
        f"the native response message role must be 'assistant'; got {message['role']!r}"
    )
    text = "".join(b.get("text", "") for b in message["content"])
    numbers = re.findall(r"\d+", text.replace(",", ""))
    assert numbers and numbers[-1] == product, (
        f"the reply's last number must be the product {product}; got numbers {numbers!r} "
        f"in text {text!r}"
    )
    assert set(numbers) <= {product, str(_LEFT), str(_RIGHT)}, (
        f"every number in the reply must be the product {product} or an operand {_LEFT}, "
        f"{_RIGHT}; got numbers {numbers!r} in text {text!r}"
    )

    usage = out["usage"]
    assert usage["inputTokens"] > 0 and usage["outputTokens"] > 0, (
        f"a prompt and a non-empty answer must both count tokens; got usage {usage!r}"
    )
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
        f"usage.totalTokens must equal inputTokens + outputTokens; got {usage!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
