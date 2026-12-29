"""update-state-machine-mints-a-new-revision-that-unqualified-runs-follow."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-state-machine-mints-a-new-revision-that-unqualified-runs-follow"
GROUP = "versioning"
SERVICES = ["stepfunctions"]
_REVISION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _definition(label: str) -> str:
    return json.dumps(
        {"StartAt": "Emit", "States": {"Emit": {"Type": "Pass", "Result": {"label": label}, "End": True}}}
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30.0)))


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and wait until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    until = _deadline(ctx, 240.0)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > until:
            raise AssertionError(f"state machine still describes after its delete: {arn!r}")
        time.sleep(2)


def _create_machine(sfn, name: str, role_arn: str, definition: str) -> dict:
    """CreateStateMachine, retried while a new role is not yet assumable by the service."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD", publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _run_output(ctx, sfn, target_arn: str) -> dict:
    """Start an execution of ``target_arn`` and return its describe once it leaves RUNNING."""
    exec_arn = sfn.start_execution(stateMachineArn=target_arn, input="{}")["executionArn"]
    until = _deadline(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > until:
            raise AssertionError(f"execution of {target_arn!r} still RUNNING at the deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The creation revision has no revisionId and each UpdateStateMachine mints a distinct one
    that the unqualified ARN runs, while version 1, published at creation, keeps its definition.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-sfnrev-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-sfnrev-")[:80]
    created = _create_machine(sfn, name, role_arn, _definition("alpha"))
    sm_arn = created["stateMachineArn"]
    ctx.on_cleanup(lambda arn=sm_arn: _drop_machine(ctx, sfn, arn), holds_earlier=True)
    v1_arn = created["stateMachineVersionArn"]
    assert v1_arn == f"{sm_arn}:1", f"first published version ARN was {v1_arn!r}"
    # the creation revision carries no revisionId; only an update mints one
    creation_rev = sfn.describe_state_machine(stateMachineArn=sm_arn).get("revisionId")
    assert creation_rev is None, f"a never-updated machine describes revisionId {creation_rev!r}"

    second = sfn.update_state_machine(stateMachineArn=sm_arn, definition=_definition("beta"))
    second_rev = second["revisionId"]
    assert _REVISION_ID.fullmatch(second_rev), f"the first update returned revisionId {second_rev!r}"
    third = sfn.update_state_machine(stateMachineArn=sm_arn, definition=_definition("gamma"))
    third_rev = third["revisionId"]
    assert _REVISION_ID.fullmatch(third_rev), f"the second update returned revisionId {third_rev!r}"
    assert len({creation_rev, second_rev, third_rev}) == 3, (
        f"creation and two updates gave revisionIds {creation_rev!r}, {second_rev!r}, {third_rev!r}"
    )
    assert "stateMachineVersionArn" not in second and "stateMachineVersionArn" not in third, (
        f"an update without publish returned a version: {second!r} / {third!r}"
    )

    latest = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert latest.get("revisionId") == third_rev, (
        f"the machine describes revision {latest.get('revisionId')!r}, not the last update's {third_rev!r}"
    )
    assert json.loads(latest["definition"]) == json.loads(_definition("gamma")), (
        f"the machine describes definition {latest['definition']!r}"
    )

    pinned = sfn.describe_state_machine(stateMachineArn=v1_arn)
    assert pinned.get("revisionId") == creation_rev, (
        f"version 1 describes revision {pinned.get('revisionId')!r}, not the creation revision it was published from"
    )
    assert json.loads(pinned["definition"]) == json.loads(_definition("alpha")), (
        f"version 1 definition changed to {pinned['definition']!r}"
    )

    unqualified = _run_output(ctx, sfn, sm_arn)
    assert unqualified["status"] == "SUCCEEDED", f"unqualified run ended {unqualified['status']!r}"
    assert json.loads(unqualified["output"]) == {"label": "gamma"}, (
        f"unqualified run produced {unqualified['output']!r}, not the latest revision's output"
    )
    via_version = _run_output(ctx, sfn, v1_arn)
    assert via_version["status"] == "SUCCEEDED", f"version 1 run ended {via_version['status']!r}"
    assert json.loads(via_version["output"]) == {"label": "alpha"}, (
        f"version 1 run produced {via_version['output']!r}, not its own revision's output"
    )
    assert via_version.get("stateMachineVersionArn") == v1_arn, (
        f"version 1 run is associated with {via_version.get('stateMachineVersionArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
