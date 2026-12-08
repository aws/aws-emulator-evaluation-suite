"""get-durable-execution-arn-past-1024-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-durable-execution-arn-past-1024-chars-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_MAX_ARN = 1024
_TOO_LONG_HEAD = "1 validation error detected: Value '"
_TOO_LONG_TAIL = (
    "' at 'durableExecutionArn' failed to satisfy constraint: "
    f"Member must have length less than or equal to {_MAX_ARN}"
)


def _padded_arn(partition: str, region: str, account: str, function: str, length: int) -> str:
    """A pattern-valid durable execution ARN whose execution id pads it to ``length`` chars."""
    head = (
        f"arn:{partition}:lambda:{region}:{account}:function:{function}"
        ":$LATEST/durable-execution/run/"
    )
    assert len(head) < length, f"ARN prefix is already {len(head)} chars, past {length}"
    return head + "x" * (length - len(head))


def _refusal(fn) -> tuple[int, str, str]:
    """HTTP status, error code and message of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return status, err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetDurableExecution bounds DurableExecutionArn at 1024 characters:
    an ARN of exactly 1024 characters passes it and meets the ARN check, one of 1025 is refused.
    """
    lam = ctx.client("lambda")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    parts = caller.split(":")
    assert len(parts) >= 6 and parts[0] == "arn" and parts[4].isdigit() and len(parts[4]) == 12, (
        f"caller identity is not an ARN with a 12-digit account: {len(parts)} parts"
    )
    partition, account = parts[1], parts[4]
    function = ctx.unique_name("sim2real-behav-absent-")

    at_max = _padded_arn(partition, ctx.region, account, function, _MAX_ARN)
    assert len(at_max) == _MAX_ARN, f"built ARN has {len(at_max)} chars, expected {_MAX_ARN}"
    status, code, message = _refusal(
        lambda: lam.get_durable_execution(DurableExecutionArn=at_max)
    )
    assert (
        (status, code) == (400, "InvalidParameterValueException")
        and message.startswith("Invalid durable execution arn: '")
        and message.endswith("'")
    ), (
        f"a {_MAX_ARN}-character ARN answered {(status, code)!r}"
        f" with message ending {message[-160:]!r}"
    )

    past_max = at_max + "x"
    status, code, message = _refusal(
        lambda: lam.get_durable_execution(DurableExecutionArn=past_max)
    )
    assert (
        (status, code) == (400, "ValidationException")
        and message.startswith(_TOO_LONG_HEAD)
        and message.endswith(_TOO_LONG_TAIL)
    ), (
        f"a {len(past_max)}-character ARN answered {(status, code)!r}"
        f" with message ending {message[-160:]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
