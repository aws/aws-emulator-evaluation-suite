"""checkpoint-durable-execution-malformed-chained-function-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-malformed-chained-function-name-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]


_NAME_PATTERN = (
    "(arn:(aws[a-zA-Z-]*)?:lambda:)?((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\\d{1}:)?"
    "(\\d{12}:)?(function:)?([a-zA-Z0-9-_\\.]+)(:(\\$LATEST(\\.PUBLISHED)?|[a-zA-Z0-9-_]+))?"
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A chained-invoke FunctionName outside the name pattern is refused at validation, before the
    checkpoint token is judged; legal name, qualified and ARN forms reach the token check instead.
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-ckpt-")
    arn = (f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:$LATEST"
           f"/durable-execution/run-one/0123456789abcdef")

    def checkpoint(target: str):
        return lam.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken="c2ltMnJlYWwtdG9rZW4=",
            Updates=[{"Id": "invoke-1", "Type": "CHAINED_INVOKE", "Action": "START",
                      "ChainedInvokeOptions": {"FunctionName": target}}],
        )

    malformed = "not a function name"
    got = _refusal(lambda: checkpoint(malformed))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{malformed}' at "
        "'updates.1.member.chainedInvokeOptions.functionName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: " + _NAME_PATTERN,
    ), f"a malformed chained FunctionName was answered {got!r}"

    legal = {
        "name": fn,
        "published qualifier": f"{fn}:$LATEST.PUBLISHED",
        "function ARN": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}",
    }
    for form, target in legal.items():
        answer = _refusal(lambda t=target: checkpoint(t))
        assert answer == ("InvalidParameterValueException", "Invalid checkpoint token"), (
            f"the {form} form passed validation but was answered {answer!r}, "
            "expected the checkpoint token to be refused"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
