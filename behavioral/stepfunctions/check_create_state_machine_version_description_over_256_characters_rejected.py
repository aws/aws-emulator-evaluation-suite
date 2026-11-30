"""create-state-machine-version-description-over-256-characters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-version-description-over-256-characters-rejected"
GROUP = "versions"
SERVICES = ["stepfunctions"]

_DESCRIPTION_MAX = 256
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _machine_deleting(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone, so no run can start."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 30
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine was still {status!r} 30 s after its delete")
        time.sleep(2)


def _create_machine(sfn, **request) -> dict:
    """CreateStateMachine, retried while the service cannot yet assume a role made moments ago."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settled(sfn, arn: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError("a Pass-only execution was still RUNNING after 90 s")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateStateMachine with publish refuses a 257-character versionDescription and creates no
    state machine, while a 256-character one publishes version 1 that keeps it and runs.
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    marker = [{"key": "sim2real", "value": CHECK}]

    role_name = ctx.unique_name("sim2real-verdesc-role-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    nonce = uuid.uuid4().hex
    definition = json.dumps({
        "StartAt": "Stamp",
        "States": {"Stamp": {"Type": "Pass", "Result": {"stamp": nonce}, "End": True}},
    })
    at_limit = f"release {nonce} ".ljust(_DESCRIPTION_MAX, "v")
    too_long = f"release {nonce} ".ljust(_DESCRIPTION_MAX + 1, "x")

    created = _create_machine(sfn, name=ctx.unique_name("sim2real-verdesc-sm-"),
                              definition=definition, roleArn=role_arn, tags=marker,
                              publish=True, versionDescription=at_limit)
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda: _machine_deleting(sfn, machine_arn))
    version_arn = created.get("stateMachineVersionArn")
    assert version_arn == f"{machine_arn}:1", (
        f"publishing on create returned {'no' if version_arn is None else 'another'} version ARN"
        ", expected the state machine ARN suffixed with :1"
    )

    version = sfn.describe_state_machine(stateMachineArn=version_arn)
    assert version.get("description") == at_limit, (
        f"version 1 reports a description of length {len(version.get('description') or '')}, "
        f"expected the {_DESCRIPTION_MAX}-character one it was published with"
    )

    refused_name = ctx.unique_name("sim2real-verdesc-no-")
    code, message = _refusal(lambda: sfn.create_state_machine(
        name=refused_name, definition=definition, roleArn=role_arn, tags=marker,
        publish=True, versionDescription=too_long))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'versionDescription' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_DESCRIPTION_MAX}",
    ), f"a 257-character versionDescription was refused with {code!r} / {message!r}"

    refused_arn = machine_arn.rsplit(":", 1)[0] + ":" + refused_name
    code, message = _refusal(lambda: sfn.describe_state_machine(stateMachineArn=refused_arn))
    assert (code, message) == (
        "StateMachineDoesNotExist", f"State Machine Does Not Exist: '{refused_arn}'",
    ), f"describing the refused state machine gave {code!r} / {message!r}"

    execution_arn = sfn.start_execution(stateMachineArn=version_arn,
                                        input=json.dumps({}))["executionArn"]
    final = _settled(sfn, execution_arn)
    assert final["status"] == "SUCCEEDED", f"the version 1 execution ended {final['status']!r}"
    assert final.get("stateMachineVersionArn") == version_arn, (
        "the execution started through version 1 does not report that version"
    )
    assert json.loads(final["output"]) == {"stamp": nonce}, (
        f"version 1 produced {final.get('output')!r}, not its published definition's result"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
