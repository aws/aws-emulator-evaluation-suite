"""describe-execution-included-data-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-execution-included-data-outside-enum-rejected"
GROUP = "execution-included-data"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
# The Pass state merges a constant under $.stamp, so the output differs from the input.
_DEFINITION = {
    "StartAt": "Stamp",
    "States": {"Stamp": {"Type": "Pass", "Result": {"shelf": "B7"}, "ResultPath": "$.stamp", "End": True}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _create_machine(sfn, name: str, role_arn: str) -> str:
    """Create the state machine, retrying while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_DEFINITION),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # IAM propagation of the role just created exposes no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _retire_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until AWS has accepted the delete."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine never reached DELETING after its delete")


def _finished(sfn, execution_arn: str) -> str:
    deadline = time.monotonic() + 60
    while True:
        status = sfn.describe_execution(executionArn=execution_arn)["status"]
        if status != "RUNNING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after 60 s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeExecution refuses an includedData value outside ALL_DATA and METADATA_ONLY, while
    both listed values describe the finished execution and ALL_DATA carries its real payloads.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sfn-incl-role-")
    machine_name = ctx.unique_name("sim2real-sfn-incl-sm-")

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    machine_arn = _create_machine(sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda arn=machine_arn: _retire_machine(sfn, arn))

    payload = {"order": 4411, "items": ["bolt", "nut"]}
    execution_arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    status = _finished(sfn, execution_arn)
    assert status == "SUCCEEDED", f"the Pass-only execution ended {status!r}, expected 'SUCCEEDED'"

    got = _refusal(lambda: sfn.describe_execution(executionArn=execution_arn, includedData="SOME_DATA"))
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'SOME_DATA' at 'includedData' failed to satisfy constraint: "
        "Member must satisfy enum value set: [ALL_DATA, METADATA_ONLY]",
    )
    assert got == expected, f"includedData='SOME_DATA' gave {got!r}, expected {expected!r}"

    full = sfn.describe_execution(executionArn=execution_arn, includedData="ALL_DATA")
    assert json.loads(full["input"]) == payload, f"ALL_DATA input reads {full.get('input')!r}"
    assert json.loads(full["output"]) == {**payload, "stamp": {"shelf": "B7"}}, (
        f"ALL_DATA output reads {full.get('output')!r}, expected the input with stamp merged in"
    )

    meta = sfn.describe_execution(executionArn=execution_arn, includedData="METADATA_ONLY")
    assert (meta["status"], meta["stateMachineArn"]) == ("SUCCEEDED", machine_arn), (
        f"METADATA_ONLY describes status={meta['status']!r} and "
        f"{'the' if meta['stateMachineArn'] == machine_arn else 'another'} state machine"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
