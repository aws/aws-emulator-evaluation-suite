"""describe-execution-arn-length-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-execution-arn-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["stepfunctions"]

_ARN_MAX = 256
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_DONE = {"StartAt": "Done", "States": {"Done": {"Type": "Succeed"}}}


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {answer!r}")


def _standard_machine(sfn, name, role_arn):
    """Create the machine, retrying only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DONE),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # IAM propagation: a just-created role is not assumable at once.
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _terminal(sfn, execution_arn):
    """Poll DescribeExecution until the execution leaves RUNNING."""
    for _ in range(30):
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        time.sleep(1)
    raise AssertionError("execution still RUNNING after 30 polls")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeExecution refuses an execution ARN of 257 characters on its length, while one of
    256 passes the length check to the lookup, and an empty one is refused on its ARN prefix.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    # The SDK checks the minimum length itself; the empty ARN must reach the service.
    raw = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    role = ctx.unique_name("sim2real-sfndesc-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    machine = ctx.unique_name("sim2real-sfndesc-")
    sm_arn = _standard_machine(sfn, machine, role_arn)
    ctx.on_cleanup(
        _gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn), "StateMachineDoesNotExist")
    )

    run_name = ctx.unique_name("run-")
    exec_arn = sfn.start_execution(stateMachineArn=sm_arn, name=run_name, input="{}")["executionArn"]
    desc = _terminal(sfn, exec_arn)
    assert (desc["status"], desc["name"], desc["stateMachineArn"]) == ("SUCCEEDED", run_name, sm_arn), (
        f"the control execution described as {desc['status']!r} {desc['name']!r}, "
        f"expected SUCCEEDED under the name it was started with"
    )

    # Execution ARNs of the check's own machine, the execution name padded to each length:
    # only the length decides whether the length check or the lookup refuses it.
    head = exec_arn.rsplit(":", 1)[0] + ":"
    at_limit = head + "e" * (_ARN_MAX - len(head))
    over = head + "e" * (_ARN_MAX + 1 - len(head))

    got = {
        "empty": _refusal(lambda: raw.describe_execution(executionArn="")),
        "at_limit": _refusal(lambda: raw.describe_execution(executionArn=at_limit)),
        "over": _refusal(lambda: raw.describe_execution(executionArn=over)),
    }
    want = {
        "empty": ("InvalidArn", "Invalid Arn: 'Invalid ARN prefix: '"),
        "at_limit": ("ExecutionDoesNotExist", f"Execution Does Not Exist: '{at_limit}'"),
        "over": (
            "ValidationException",
            f"1 validation error detected: Value '{over}' at 'executionArn' failed to satisfy "
            f"constraint: Member must have length less than or equal to {_ARN_MAX}",
        ),
    }
    assert got == want, f"DescribeExecution refusals were {got!r}, expected {want!r}"

    again = sfn.describe_execution(executionArn=exec_arn)
    assert again["status"] == "SUCCEEDED", f"the control execution now reads {again['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
