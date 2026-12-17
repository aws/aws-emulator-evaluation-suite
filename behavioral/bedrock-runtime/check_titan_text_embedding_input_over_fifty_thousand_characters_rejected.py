"""titan-text-embedding-input-over-fifty-thousand-characters-rejected."""
from __future__ import annotations

import json
import math

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "titan-text-embedding-input-over-fifty-thousand-characters-rejected"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
_LIMIT = 50000
_SAME = 0.9999


def _invoke(runtime, text: str) -> dict:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": text, "dimensions": 256}).encode("utf-8"),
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
    """Titan V2 embeds an input of exactly 50,000 characters and refuses one of 50,001 with a
    ValidationException naming both lengths; the 50,000-character text then embeds again to the same
    token count and a vector of cosine above 0.9999 with the first.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/titan-embedding-models.html
    """
    runtime = ctx.client("bedrock-runtime")
    at_limit = "a" * _LIMIT

    first = _invoke(runtime, at_limit)
    assert len(first["embedding"]) == 256, f"the at-limit input returned {len(first['embedding'])} values"
    tokens = first["inputTextTokenCount"]
    assert isinstance(tokens, int) and tokens > 0, f"the at-limit input counted {tokens!r} tokens"

    code, message, status = _refusal(lambda: _invoke(runtime, at_limit + "a"))
    assert (code, status) == ("ValidationException", 400), (
        f"a {_LIMIT + 1}-character input was refused as {code!r} with HTTP {status}"
    )
    expected = (
        f"Malformed input request: expected maxLength: {_LIMIT}, actual: {_LIMIT + 1}, "
        "please reformat your input and try again."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    again = _invoke(runtime, at_limit)
    assert len(again["embedding"]) == 256 and again["inputTextTokenCount"] == tokens, (
        f"after the refusal, the at-limit input gave {len(again['embedding'])} values and "
        f"{again['inputTextTokenCount']!r} tokens, expected 256 and {tokens}"
    )
    similarity = _cosine(again["embedding"], first["embedding"])
    assert similarity > _SAME, (
        f"after the refusal, the at-limit input embedded at cosine {similarity!r} to its first vector, "
        f"expected above {_SAME}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
