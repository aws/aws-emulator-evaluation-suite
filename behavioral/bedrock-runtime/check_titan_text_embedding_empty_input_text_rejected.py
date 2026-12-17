"""titan-text-embedding-empty-input-text-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "titan-text-embedding-empty-input-text-rejected"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"


def _invoke(runtime, text: str) -> dict:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": text, "dimensions": 256}).encode("utf-8"),
    )
    return json.loads(resp["body"].read())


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
    """Titan V2 refuses an empty inputText with a ValidationException naming the one-character
    minimum, while a one-character input embeds with a positive token count.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
    """
    runtime = ctx.client("bedrock-runtime")

    single = _invoke(runtime, "q")
    assert len(single["embedding"]) == 256, f"a one-character input returned {len(single['embedding'])} values"
    assert single["inputTextTokenCount"] > 0, (
        f"a one-character input counted {single['inputTextTokenCount']!r} tokens"
    )

    code, message, status = _refusal(lambda: _invoke(runtime, ""))
    assert (code, status) == ("ValidationException", 400), (
        f"an empty inputText was refused as {code!r} with HTTP {status}"
    )
    expected = (
        "Malformed input request: expected minLength: 1, actual: 0, "
        "please reformat your input and try again."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
