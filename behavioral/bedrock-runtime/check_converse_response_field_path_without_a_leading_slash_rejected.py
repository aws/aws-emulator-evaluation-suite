"""converse-response-field-path-without-a-leading-slash-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "converse-response-field-path-without-a-leading-slash-rejected"
GROUP = "data-plane"
SERVICES = ["bedrock-runtime"]

MODEL_ID = "amazon.nova-lite-v1:0"


def _ask(rt, paths: list[str]) -> dict:
    return rt.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": "Reply with only the word READY."}]}],
        inferenceConfig={"maxTokens": 16, "temperature": 0},
        additionalModelResponseFieldPaths=paths,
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
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A response field path that is not a JSON Pointer is refused with a 400 ValidationException,
    while a well-formed pointer to a field the model never returns is ignored and the call succeeds.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
    """
    rt = ctx.client("bedrock-runtime")

    ok = _ask(rt, ["/no_such_field"])
    text = "".join(b.get("text", "") for b in ok["output"]["message"]["content"])
    assert ok["stopReason"] == "end_turn", f"the control ended with {ok['stopReason']!r}"
    assert "READY" in text.upper(), f"the control answered {text!r}, expected READY"

    paths = ["/no_such_field", "no_such_field"]
    bad = paths.index("no_such_field")
    got = _refusal(lambda: _ask(rt, paths))
    message = (
        "The additionalModelResponseFieldPaths field contains an invalid JSON pointer at index "
        f"{bad}. Correct the JSON pointer at index {bad} and try again."
    )
    assert got == ("ValidationException", message, 400), (
        f"a path without a leading slash should be refused; got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
