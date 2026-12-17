"""converse-seventeen-request-metadata-entries-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-seventeen-request-metadata-entries-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-runtime"]

MODEL_ID = "amazon.nova-lite-v1:0"
LIMIT = 16


def _ask(rt, entries: int) -> dict:
    return rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": "Reply with only the word READY."}]}],
        inferenceConfig={"maxTokens": 16, "temperature": 0},
        requestMetadata={f"key{i:02d}": f"value{i:02d}" for i in range(entries)},
    )


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and status of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Converse accepts requestMetadata with 16 entries and refuses 17 with a 400 ValidationException,
    so the fixed map bound is enforced per request.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
    """
    rt = ctx.client("bedrock-runtime")

    ok = _ask(rt, LIMIT)
    text = "".join(b.get("text", "") for b in ok["output"]["message"]["content"])
    assert ok["stopReason"] == "end_turn", f"the control ended with {ok['stopReason']!r}"
    assert "READY" in text.upper(), f"the control answered {text!r}, expected READY"

    got = _refusal(lambda: _ask(rt, LIMIT + 1))
    message = (
        "1 validation error detected: Value at 'requestMetadata' failed to satisfy constraint: "
        f"Member must have length less than or equal to {LIMIT}"
    )
    assert got == ("ValidationException", message, 400), (
        f"{LIMIT + 1} metadata entries should be refused; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
