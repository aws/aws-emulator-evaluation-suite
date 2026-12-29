"""start-execution-unpublished-version-number-rejected-until-published."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-unpublished-version-number-rejected-until-published"
GROUP = "versions"
SERVICES = ["stepfunctions"]

_ASSUME_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

def _definition(label: str) -> str:
    """A one-state workflow whose output is ``label``."""
    return json.dumps({
        "StartAt": "Label",
        "States": {"Label": {"Type": "Pass", "Result": {"label": label}, "End": True}},
    })

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until reads no longer find it, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 300.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("state machine still describable 300 s after its delete")
        time.sleep(2)


def _machine(ctx, sfn, iam, name: str) -> str:
    """A STANDARD state machine under a fresh role, retrying while the role propagates."""
    role = ctx.unique_name("sim2real-sfnunpub-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_STATES,
        Tags=[{"Key": "sim2real", "Value": "sfn-unpublished-version"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_definition("one"), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": "sfn-unpublished-version"}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is refused until IAM has propagated it to Step Functions.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
    return arn


def _finish(ctx, sfn, execution_arn: str) -> dict:
    """Poll DescribeExecution until the execution reaches a terminal status."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 30.0))
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] in _TERMINAL:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the poll ran out")
        time.sleep(1)


def _refused(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _listed(sfn, target: str) -> set:
    """Every execution ARN ListExecutions returns for ``target``, across all pages."""
    found: set = set()
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=target):
        found |= {e["executionArn"] for e in page["executions"]}
    return found


def _run_to_end(ctx, sfn, target: str) -> dict:
    started = sfn.start_execution(stateMachineArn=target)["executionArn"]
    desc = _finish(ctx, sfn, started)
    assert desc["status"] == "SUCCEEDED", f"execution ended {desc['status']!r}"
    return desc


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartExecution on a version number not yet published is refused with
    StateMachineDoesNotExist and starts nothing; once that version is published, the same call
    runs it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-state-machine-version.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sm_arn = _machine(ctx, sfn, iam, ctx.unique_name("sim2real-sfnunpub-"))
    one = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    assert one == f"{sm_arn}:1", f"first version ARN was {one!r}"
    two = f"{sm_arn}:2"

    control = _run_to_end(ctx, sfn, one)
    assert json.loads(control["output"]) == {"label": "one"}, f"version 1 returned {control['output']!r}"

    code, message = _refused(lambda: sfn.start_execution(stateMachineArn=two))
    assert (code, message) == ("StateMachineDoesNotExist", f"State Machine Version Does Not Exist: '{two}'"), (
        f"starting the unpublished version 2 gave {code!r}: {message!r}"
    )

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 30.0))
    while True:
        listed = _listed(sfn, sm_arn)
        if control["executionArn"] in listed or time.monotonic() > deadline:
            break
        # ListExecutions may show a closed execution a moment after it ends.
        time.sleep(2)
    assert listed == {control["executionArn"]}, (
        f"expected only the version 1 execution listed, found {len(listed)} execution(s)"
    )

    sfn.update_state_machine(stateMachineArn=sm_arn, definition=_definition("two"))
    published = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    assert published == two, f"the second published version ARN was {published!r}, expected {two!r}"

    now = _run_to_end(ctx, sfn, two)
    assert now.get("stateMachineVersionArn") == two, (
        f"the execution names version {now.get('stateMachineVersionArn')!r}"
    )
    assert json.loads(now["output"]) == {"label": "two"}, f"version 2 returned {now['output']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
