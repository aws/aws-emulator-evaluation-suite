"""titan-text-embedding-generation-parameter-rejected-as-extraneous."""
from __future__ import annotations

import json
import math

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "titan-text-embedding-generation-parameter-rejected-as-extraneous"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
_TEXT = "Beekeepers move the hives before the almond bloom"
_SAME = 0.9999


def _invoke(runtime, **extra) -> dict:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": _TEXT, "dimensions": 256, **extra}).encode("utf-8"),
    )
    return json.loads(resp["body"].read())


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Titan V2 refuses a body adding maxTokenCount as an extraneous key instead of ignoring it, and
    the same body without it embeds as before (256 values, cosine above 0.9999).

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/titan-embedding-models.html
    """
    runtime = ctx.client("bedrock-runtime")

    before = _invoke(runtime)["embedding"]
    assert len(before) == 256, f"the control request returned {len(before)} values"

    code, message, status = _refusal(lambda: _invoke(runtime, maxTokenCount=5))
    assert (code, status) == ("ValidationException", 400), (
        f"a body with maxTokenCount was refused as {code!r} with HTTP {status}"
    )
    expected = (
        "Malformed input request: extraneous key [maxTokenCount] is not permitted, "
        "please reformat your input and try again."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    after = _invoke(runtime)["embedding"]
    similarity = _cosine(after, before)
    assert len(after) == 256 and similarity > _SAME, (
        f"after the refusal the control body gave {len(after)} values at cosine {similarity!r} "
        f"to its first vector, expected 256 above {_SAME}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
