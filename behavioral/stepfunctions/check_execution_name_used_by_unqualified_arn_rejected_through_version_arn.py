"""execution-name-used-by-unqualified-arn-rejected-through-version-arn."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execution-name-used-by-unqualified-arn-rejected-through-version-arn"
GROUP = "versioning"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ANNOTATE = json.dumps({
    "StartAt": "Annotate",
    "States": {"Annotate": {"Type": "Pass", "Parameters": {"got.$": "$"}, "End": True}},
})


def _teardown(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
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


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine, then read until it reads DELETING or is gone; no run of it is still going."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 40 s after DeleteStateMachine")


def _published_machine(sfn, name: str, role_arn: str) -> dict:
    """CreateStateMachine with publish, retried while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=_ANNOTATE, type="STANDARD", publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _arn(ctx, resource: str) -> str:
    """The pattern of a Step Functions ARN in this Region and account for ``resource``."""
    return rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(resource)}"


def _settled(ctx, sfn, execution_arn: str) -> dict:
    """DescribeExecution once the execution has left RUNNING."""
    left = ctx.time_left()
    limit = 120.0 if left is None else max(5.0, min(120.0, left - 30))
    deadline = time.monotonic() + limit
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {limit:.0f} s")
        time.sleep(1)


def _start(ctx, sfn, target: str, machine_name: str, name: str, payload: dict) -> dict:
    started = sfn.start_execution(stateMachineArn=target, name=name, input=json.dumps(payload))
    ctx.on_cleanup(_teardown(
        lambda a=started["executionArn"]: sfn.stop_execution(executionArn=a), "ExecutionDoesNotExist",
    ))
    assert re.fullmatch(_arn(ctx, f"execution:{machine_name}:{name}"), started["executionArn"]), (
        f"the run started through {target!r} returned executionArn {started['executionArn']!r}"
    )
    return started


def _version_runs(sfn, version_arn: str) -> set:
    """Every execution ARN ListExecutions reports for the version, all pages."""
    found = set()
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=version_arn):
        found.update(e["executionArn"] for e in page["executions"])
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Execution names are unique per state machine across its ARNs: a name an unqualified-ARN run took is
    refused through a version ARN with ExecutionAlreadyExists, and the first run stays unchanged.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-nm-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-nm-sm-")
    created = _published_machine(sfn, machine_name, role_arn)
    machine_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda a=machine_arn: _remove_machine(sfn, a))
    assert re.fullmatch(_arn(ctx, f"stateMachine:{machine_name}"), machine_arn), (
        f"CreateStateMachine returned stateMachineArn {machine_arn!r}"
    )
    version_arn = created["stateMachineVersionArn"]
    assert version_arn == f"{machine_arn}:1", f"published version ARN was {version_arn!r}"

    taken = ctx.unique_name("sim2real-nm-taken-")
    first = _start(ctx, sfn, machine_arn, machine_name, taken, {"via": "unqualified"})
    first_done = _settled(ctx, sfn, first["executionArn"])
    assert first_done["status"] == "SUCCEEDED", f"the unqualified run ended {first_done['status']!r}"

    fresh = _start(
        ctx, sfn, version_arn, machine_name, ctx.unique_name("sim2real-nm-fresh-"), {"via": "version"},
    )
    fresh_done = _settled(ctx, sfn, fresh["executionArn"])
    assert fresh_done["status"] == "SUCCEEDED", f"the version run ended {fresh_done['status']!r}"
    assert fresh_done.get("stateMachineVersionArn") == version_arn, (
        f"the fresh-name version run reports version {fresh_done.get('stateMachineVersionArn')!r}"
    )

    code, message = _refusal(lambda: sfn.start_execution(
        stateMachineArn=version_arn, name=taken, input=json.dumps({"via": "version-reuse"}),
    ))
    assert (code, message) == ("ExecutionAlreadyExists", f"Execution Already Exists: '{first['executionArn']}'"), (
        f"reusing the name through the version ARN was refused with {code!r} / {message!r}"
    )

    again = sfn.describe_execution(executionArn=first["executionArn"])
    assert json.loads(again["input"]) == {"via": "unqualified"}, (
        f"the first run's input changed to {again['input']!r} after the refused start"
    )
    assert json.loads(again["output"]) == {"got": {"via": "unqualified"}}, (
        f"the first run's output changed to {again['output']!r} after the refused start"
    )
    assert "stateMachineVersionArn" not in again, (
        f"the first run became tied to version {again.get('stateMachineVersionArn')!r}"
    )

    deadline = time.monotonic() + 60
    listed = _version_runs(sfn, version_arn)
    while fresh["executionArn"] not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _version_runs(sfn, version_arn)
    assert fresh["executionArn"] in listed, "ListExecutions on the version never listed its own run"
    assert first["executionArn"] not in listed, (
        "ListExecutions on the version lists the unqualified run whose name it refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
