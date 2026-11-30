"""checkpoint-chained-invoke-trace-id-over-8192-characters-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-chained-invoke-trace-id-over-8192-characters-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_TRACE_STEM = "Root=1-00000000-000000000000000000000000;Sampled=0;Filler="


def _trace_header(length: int) -> str:
    return _TRACE_STEM + "f" * (length - len(_TRACE_STEM))


def _refused_with(fn):
    """(code, message) of the refusal ``fn`` draws; raise if it is accepted."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the checkpoint was accepted: {accepted!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses a chained-invoke XAmznTraceId over 8192 characters on
    length; one of exactly 8192 passes validation and is refused on its checkpoint token instead.
    """
    lam = ctx.client("lambda")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    fn = ctx.unique_name("sim2real-behav-fn-")
    execution_arn = (
        f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}:$LATEST"
        f"/durable-execution/{fn}-run/{fn}-id"
    )
    token = base64.b64encode(b"sim2real-checkpoint-token" * 3).decode()

    def checkpoint(trace_id: str):
        return lam.checkpoint_durable_execution(
            DurableExecutionArn=execution_arn,
            CheckpointToken=token,
            Updates=[{
                "Id": "chained-1",
                "Type": "CHAINED_INVOKE",
                "Action": "START",
                "ChainedInvokeOptions": {"FunctionName": fn, "XAmznTraceId": trace_id},
            }],
        )

    at_limit, over = _trace_header(8192), _trace_header(8193)
    assert (len(at_limit), len(over)) == (8192, 8193), "trace headers built to the wrong length"

    got_at_limit = _refused_with(lambda: checkpoint(at_limit))
    assert got_at_limit == (
        "InvalidParameterValueException", "Invalid checkpoint token"
    ), f"an 8192-character trace header drew {(got_at_limit[0], got_at_limit[1][:300])!r}"

    got_over = _refused_with(lambda: checkpoint(over))
    assert got_over == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at "
        "'updates.1.member.chainedInvokeOptions.xAmznTraceId' failed to satisfy constraint: "
        "Member must have length less than or equal to 8192",
    ), f"an 8193-character trace header drew {(got_over[0], got_over[1][:300])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
