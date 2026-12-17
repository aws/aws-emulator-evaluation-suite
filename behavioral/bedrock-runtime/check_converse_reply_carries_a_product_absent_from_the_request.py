"""converse-reply-carries-a-product-absent-from-the-request."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "converse-reply-carries-a-product-absent-from-the-request"
GROUP = "computed-output"
SERVICES = ["bedrock-runtime"]

# Tool use and greedy decoding behave per model, so the model is pinned.
MODEL_ID = "amazon.nova-lite-v1:0"
_LEFT, _RIGHT = 37, 43
_PROMPT = f"Compute {_LEFT}*{_RIGHT}. Answer with digits only."


def _record_sent_bodies(client, operation: str) -> list[bytes]:
    """Collect the exact request body bytes each attempt of ``operation`` puts on the wire."""
    sent: list[bytes] = []

    def _keep(request, **_):
        body = request.body
        sent.append(body if isinstance(body, bytes) else (body or "").encode())

    client.meta.events.register(f"before-send.bedrock-runtime.{operation}", _keep)
    return sent


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Converse answers a two-digit multiplication with the product, a number the request never
    carries, so a target that echoes or templates the prompt cannot produce it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
    """
    rt = ctx.client("bedrock-runtime")
    product = str(_LEFT * _RIGHT)
    sent = _record_sent_bodies(rt, "Converse")

    resp = rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": _PROMPT}]}],
        inferenceConfig={"maxTokens": 64, "temperature": 0.0},
    )

    assert sent, "no Converse request body was observed leaving the client"
    leaked = [b for b in sent if product.encode() in b]
    assert not leaked, (
        f"precondition: the product {product!r} must not appear in the request bytes; "
        f"it appeared in {len(leaked)} of {len(sent)} sent bodies"
    )
    assert all(str(_LEFT).encode() in b and str(_RIGHT).encode() in b for b in sent), (
        f"the request must carry both operands {_LEFT} and {_RIGHT}; sent bodies: {sent!r}"
    )

    assert resp["stopReason"] == "end_turn", (
        f"a short digits-only answer within 64 tokens must end with stopReason 'end_turn'; "
        f"got {resp['stopReason']!r}"
    )
    content = resp["output"]["message"]["content"]
    text = "".join(b["text"] for b in content if "text" in b)
    numbers = re.findall(r"\d+", text.replace(",", ""))
    assert numbers and numbers[-1] == product, (
        f"the reply's last number must be the product {product}; got numbers {numbers!r} "
        f"in text {text!r}"
    )
    assert set(numbers) <= {product, str(_LEFT), str(_RIGHT)}, (
        f"every number in the reply must be the product {product} or an operand {_LEFT}, "
        f"{_RIGHT}; got numbers {numbers!r} in text {text!r}"
    )
    assert resp["output"]["message"]["role"] == "assistant", (
        f"the reply message role must be 'assistant'; got {resp['output']['message']['role']!r}"
    )

    usage = resp["usage"]
    assert usage["inputTokens"] > 0 and usage["outputTokens"] > 0, (
        f"a prompt and a non-empty answer must both count tokens; got usage {usage!r}"
    )
    assert usage["totalTokens"] == usage["inputTokens"] + usage["outputTokens"], (
        f"usage.totalTokens must equal inputTokens + outputTokens; got {usage!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
