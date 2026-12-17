"""titan-text-embedding-unsupported-dimensions-rejected."""
from __future__ import annotations

import json
import math

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "titan-text-embedding-unsupported-dimensions-rejected"
GROUP = "embeddings"
SERVICES = ["bedrock-runtime"]

_MODEL = "amazon.titan-embed-text-v2:0"
_TEXT = "Ferry crossings pause when the swell passes three metres"


def _invoke(runtime, dimensions: int) -> dict:
    resp = runtime.invoke_model(
        modelId=_MODEL,
        contentType="application/json",
        accept="application/json",
        body=json.dumps({"inputText": _TEXT, "dimensions": dimensions}).encode("utf-8"),
    )
    return json.loads(resp["body"].read())


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(
        f"expected a refusal, but the call succeeded with {len(result.get('embedding', []))} values"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Titan V2 refuses dimensions=384 with a ValidationException rather than truncating, while the
    neighbouring 256 and 512 still return unit vectors of that length.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
    """
    runtime = ctx.client("bedrock-runtime")

    control = _invoke(runtime, 256)["embedding"]
    norm = math.sqrt(sum(x * x for x in control))
    assert len(control) == 256 and abs(norm - 1.0) < 1e-3, (
        f"dimensions=256 returned {len(control)} values with norm {norm!r}"
    )

    code, message, status = _refusal(lambda: _invoke(runtime, 384))
    assert (code, status) == ("ValidationException", 400), (
        f"dimensions=384 was refused as {code!r} with HTTP {status}"
    )
    expected = (
        "Malformed input request: #: only 1 subschema matches out of 2, "
        "please reformat your input and try again."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    upper = _invoke(runtime, 512)["embedding"]
    upper_norm = math.sqrt(sum(x * x for x in upper))
    assert len(upper) == 512 and abs(upper_norm - 1.0) < 1e-3, (
        f"dimensions=512 returned {len(upper)} values with norm {upper_norm!r} after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
