"""distributed-map-label-over-40-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-label-over-40-characters-rejected"
GROUP = "definition-limits"
SERVICES = ["stepfunctions"]

_LABEL_MAX = 40
_ITEMS = ["north", "south", "east"]
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_RUN_ATTEMPTS = 4


def _definition(label: str) -> str:
    """One Distributed Map over the input's items, each child echoing its item."""
    return json.dumps({
        "StartAt": "Fan",
        "States": {
            "Fan": {
                "Type": "Map",
                "Label": label,
                "ItemsPath": "$.items",
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                    "StartAt": "Echo",
                    "States": {"Echo": {"Type": "Pass", "End": True}},
                },
                "End": True,
            }
        },
    })


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "plane:control",
    "cap:c3",
)
def run(ctx) -> None:
    """A Distributed Map Label of 41 characters is refused at CreateStateMachine and creates nothing,
    while a 40-character Label is accepted and appears in the Map Run ARN of a run that succeeds.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_CreateStateMachine.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    accepted_name = ctx.unique_name("sim2real-lbl-ok-")
    refused_name = ctx.unique_name("sim2real-lbl-long-")
    role_arn = _role(ctx, iam, [accepted_name, refused_name])
    prefix = role_arn.split(":")[1]
    machine_base = f"arn:{prefix}:states:{ctx.region}:{ctx.account}:stateMachine:"

    at_limit = ("lbl-" + "0123456789" * 4)[:_LABEL_MAX]
    over_limit = at_limit + "z"
    assert (len(at_limit), len(over_limit)) == (_LABEL_MAX, _LABEL_MAX + 1), (
        f"labels are {len(at_limit)!r} and {len(over_limit)!r} characters long"
    )

    machine_arn = _create_machine(ctx, sfn, accepted_name, _definition(at_limit), role_arn)
    assert machine_arn == machine_base + accepted_name, (
        f"the accepted state machine ARN has an unexpected form of {len(machine_arn)!r} characters"
    )

    code, message = _refusal(ctx, sfn, refused_name, _definition(over_limit), role_arn)
    expected = (
        "Invalid State Machine Definition: 'INVALID_LABEL_NAME: Invalid Label name: "
        f"Label '{over_limit}' for State 'Fan' exceeds the {_LABEL_MAX}-character limit "
        "allowed by the service at /States/Fan'"
    )
    assert (code, message) == ("InvalidDefinition", expected), (
        f"a {_LABEL_MAX + 1!r}-character Label was refused with {code!r} {message!r}, "
        f"expected InvalidDefinition {expected!r}"
    )
    gone = _describe_code(sfn, machine_base + refused_name)
    assert gone == "StateMachineDoesNotExist", (
        f"DescribeStateMachine of the refused name answered {gone!r}, expected StateMachineDoesNotExist"
    )

    final = _run_to_success(ctx, sfn, machine_arn)
    assert json.loads(final["output"]) == _ITEMS, (
        f"the Map returned {final['output']!r}, expected the items {_ITEMS!r} in order"
    )
    runs = _map_runs(sfn, final["executionArn"])
    assert len(runs) == 1, f"the execution lists {len(runs)!r} Map Runs, expected 1"
    run_arn = runs[0]["mapRunArn"]
    label_part = run_arn.split(":mapRun:", 1)[-1].rsplit(":", 1)[0]
    assert label_part == f"{accepted_name}/{at_limit}", (
        f"the Map Run ARN names {label_part!r}, expected the state machine name and the "
        f"{_LABEL_MAX!r}-character label"
    )
    described = _map_run_done(sfn, run_arn)
    counts = described["itemCounts"]
    assert (described["status"], counts["succeeded"], counts["total"]) == (
        "SUCCEEDED", len(_ITEMS), len(_ITEMS)
    ), (
        f"the Map Run ended {described['status']!r} counting {counts!r}, expected SUCCEEDED "
        f"with {len(_ITEMS)!r} items all succeeded"
    )


def _map_run_done(sfn, run_arn: str) -> dict:
    """DescribeMapRun once the run has left RUNNING."""
    deadline = time.monotonic() + 60
    while True:
        desc = sfn.describe_map_run(mapRunArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the Map Run was still RUNNING 60 s after its execution ended")
        time.sleep(2)


def _role(ctx, iam, machine_names) -> str:
    """A role Step Functions assumes, allowed to start and read its own machines' child runs."""
    name = ctx.unique_name("sim2real-lbl-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real distributed map label limit",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = arn.split(":")[1]
    base = f"arn:{part}:states:{ctx.region}:{ctx.account}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["states:StartExecution"],
                "Resource": [f"{base}:stateMachine:{m}" for m in machine_names],
            },
            {
                "Effect": "Allow",
                "Action": ["states:DescribeExecution", "states:StopExecution"],
                "Resource": [f"{base}:execution:{m}/*" for m in machine_names]
                + [f"{base}:execution:{m}:*" for m in machine_names],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="map-children"), "NoSuchEntity"
    ))
    return arn


def _create_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """Create a Standard machine, retrying while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # A new role's trust reaches Step Functions with no readable signal.
            time.sleep(min(2 ** attempt, 16))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(sfn, a))
        return arn
    raise AssertionError("CreateStateMachine refused the new role on every attempt")


def _refusal(ctx, sfn, name: str, definition: str, role_arn: str) -> tuple[str, str]:
    """(code, message) of a create expected to fail; an accepted machine is deleted, then raises."""
    try:
        made = sfn.create_state_machine(
            name=name, definition=definition, roleArn=role_arn, type="STANDARD",
            tags=[{"key": "sim2real", "value": CHECK}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda a=made["stateMachineArn"]: _drop_machine(sfn, a))
    raise AssertionError(f"CreateStateMachine accepted a {_LABEL_MAX + 1!r}-character Label")


def _describe_code(sfn, arn: str) -> str:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "the state machine exists"


def _run_to_success(ctx, sfn, machine_arn: str) -> dict:
    """Run until one execution succeeds; an early run may fail while the role's policy propagates."""
    # IAM exposes no signal that a new inline policy is in force.
    time.sleep(10)  # fixed-wait: IAM propagation of the role's inline policy
    final: dict = {}
    for attempt in range(_RUN_ATTEMPTS):
        arn = sfn.start_execution(
            stateMachineArn=machine_arn,
            name=ctx.unique_name("sim2real-lbl-run-"),
            input=json.dumps({"items": _ITEMS}),
        )["executionArn"]
        ctx.on_cleanup(lambda a=arn: _settle(sfn, a))
        final = _wait_done(ctx, sfn, arn)
        if final["status"] == "SUCCEEDED":
            return final
        time.sleep(5 * (attempt + 1))
    raise AssertionError(
        f"no execution succeeded in {_RUN_ATTEMPTS!r} attempts; the last ended "
        f"{final.get('status')!r} with {final.get('error')!r}"
    )


def _wait_done(ctx, sfn, arn: str) -> dict:
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60))
    deadline = time.monotonic() + cap
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution was still {desc['status']!r} after {cap!r} s")
        time.sleep(2)


def _map_runs(sfn, execution_arn: str) -> list:
    found = []
    for page in sfn.get_paginator("list_map_runs").paginate(executionArn=execution_arn):
        found.extend(page["mapRuns"])
    return found


def _settle(sfn, arn: str) -> None:
    """Stop the execution if it still runs and wait for its end, so its machine can go."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Cleanup", cause="check finished")
    deadline = time.monotonic() + 60
    while sfn.describe_execution(executionArn=arn)["status"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError("the execution had not ended 60 s after cleanup stopped it")
        time.sleep(2)


def _drop_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it reads as gone, before its role is removed."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 300
    pause = 1.0
    while time.monotonic() < deadline:
        if _describe_code(sfn, arn) == "StateMachineDoesNotExist":
            return
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("the state machine still read as present 300 s after its delete")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
