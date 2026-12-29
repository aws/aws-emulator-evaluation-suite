"""distributed-map-duplicate-label-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-duplicate-label-rejected"
GROUP = "definition-limits"
SERVICES = ["stepfunctions"]

_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")
_ATTEMPTS = 4


def _two_maps(first_label: str, second_label: str) -> str:
    """Two Distributed Maps in sequence; the second writes its result beside the first's."""
    def fan(label: str, inner: str, result_path: str, follow: dict) -> dict:
        state = {
            "Type": "Map",
            "Label": label,
            "ItemsPath": "$.words",
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
                "StartAt": inner,
                "States": {inner: {"Type": "Pass", "End": True}},
            },
            "ResultPath": result_path,
        }
        state.update(follow)
        return state

    return json.dumps({
        "StartAt": "First",
        "States": {
            "First": fan(first_label, "KeepFirst", "$.first", {"Next": "Second"}),
            "Second": fan(second_label, "KeepSecond", "$.second", {"End": True}),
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
    """Two Distributed Map states sharing one Label are refused at CreateStateMachine and nothing is
    created, while distinct Labels are accepted and each names its own Map Run.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-map-distributed.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_CreateStateMachine.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    good_name = ctx.unique_name("sim2real-dup-ok-")
    bad_name = ctx.unique_name("sim2real-dup-bad-")
    role_arn = _states_role(ctx, iam, [good_name, bad_name])
    prefix = role_arn.split(":")[1]
    machines = f"arn:{prefix}:states:{ctx.region}:{ctx.account}:stateMachine:"
    words = ["alpha", "beta"]

    machine_arn = _make_machine(ctx, sfn, good_name, _two_maps("fan-a", "fan-b"), role_arn)
    assert machine_arn == machines + good_name, (
        f"the accepted machine's ARN is not the expected form ({len(machine_arn)!r} characters)"
    )

    shared = "fan"
    code, message = _refused_create(ctx, sfn, bad_name, _two_maps(shared, shared), role_arn)
    expected = (
        "Invalid State Machine Definition: 'DUPLICATE_LABEL_NAME: Duplicate Label name: "
        f"{shared} at /States/Second'"
    )
    assert (code, message) == ("InvalidDefinition", expected), (
        f"a repeated Label was refused with {code!r} {message!r}, "
        f"expected InvalidDefinition {expected!r}"
    )
    absent = _read_code(sfn, machines + bad_name)
    assert absent == "StateMachineDoesNotExist", (
        f"the refused name reads back as {absent!r}, expected StateMachineDoesNotExist"
    )

    done = _succeed_once(ctx, sfn, machine_arn, words)
    out = json.loads(done["output"])
    assert (out["first"], out["second"]) == (words, words), (
        f"the two Maps returned {out.get('first')!r} and {out.get('second')!r}, expected {words!r}"
    )
    run_arns = []
    for page in sfn.get_paginator("list_map_runs").paginate(executionArn=done["executionArn"]):
        run_arns.extend(r["mapRunArn"] for r in page["mapRuns"])
    named = sorted(a.split(":mapRun:", 1)[-1].rsplit(":", 1)[0] for a in run_arns)
    assert named == [f"{good_name}/fan-a", f"{good_name}/fan-b"], (
        f"the Map Runs carry {[n.split('/')[-1] for n in named]!r}, expected one run labelled "
        "fan-a and one labelled fan-b under the state machine name"
    )


def _states_role(ctx, iam, names) -> str:
    """An assumable role whose inline policy lets these machines start and read child runs."""
    role_name = ctx.unique_name("sim2real-dup-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real distributed map label uniqueness",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    scope = f"arn:{arn.split(':')[1]}:states:{ctx.region}:{ctx.account}"
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "states:StartExecution",
                "Resource": [f"{scope}:stateMachine:{n}" for n in names],
            },
            {
                "Effect": "Allow",
                "Action": ["states:DescribeExecution", "states:StopExecution"],
                "Resource": [f"{scope}:execution:{n}{sep}*" for n in names for sep in ("/", ":")],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="child-runs",
                        PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="child-runs"), "NoSuchEntity"
    ))
    return arn


def _make_machine(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """Create the Standard machine; AccessDenied is retried while the role's trust propagates."""
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            # Role trust has no readable propagation signal.
            time.sleep(min(2 ** attempt, 16))
            continue
        ctx.on_cleanup(lambda a=arn: _remove_machine(sfn, a))
        return arn
    raise AssertionError("the new role was never accepted by CreateStateMachine")


def _refused_create(ctx, sfn, name: str, definition: str, role_arn: str) -> tuple[str, str]:
    """(code, message) of a refused create; an accepted one is cleaned up and the check fails."""
    try:
        resp = sfn.create_state_machine(
            name=name, definition=definition, roleArn=role_arn, type="STANDARD",
            tags=[{"key": "sim2real", "value": CHECK}],
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda a=resp["stateMachineArn"]: _remove_machine(sfn, a))
    raise AssertionError("CreateStateMachine accepted two Map states with the same Label")


def _read_code(sfn, arn: str) -> str:
    try:
        sfn.describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


def _succeed_once(ctx, sfn, machine_arn: str, words: list) -> dict:
    """The first execution that succeeds; earlier ones may fail while the inline policy propagates."""
    # IAM exposes no signal that a new inline policy is in force.
    time.sleep(10)  # fixed-wait: IAM propagation of the role's inline policy
    last: dict = {}
    for attempt in range(_ATTEMPTS):
        arn = sfn.start_execution(
            stateMachineArn=machine_arn,
            name=ctx.unique_name("sim2real-dup-run-"),
            input=json.dumps({"words": words}),
        )["executionArn"]
        ctx.on_cleanup(lambda a=arn: _finish(sfn, a))
        last = _terminal(ctx, sfn, arn)
        if last["status"] == "SUCCEEDED":
            return last
        time.sleep(5 * (attempt + 1))
    raise AssertionError(
        f"{_ATTEMPTS!r} executions ran and none succeeded; the last ended "
        f"{last.get('status')!r} with {last.get('error')!r}"
    )


def _terminal(ctx, sfn, arn: str) -> dict:
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60))
    deadline = time.monotonic() + cap
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution stayed {desc['status']!r} for {cap!r} s")
        time.sleep(2)


def _finish(sfn, arn: str) -> None:
    """Leave the execution ended, stopping it first when it still runs."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="Cleanup", cause="check finished")
    deadline = time.monotonic() + 60
    while sfn.describe_execution(executionArn=arn)["status"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still running 60 s after the cleanup stop")
        time.sleep(2)


def _remove_machine(sfn, arn: str) -> None:
    """Delete, then poll until not-found so the role is removed only after the machine."""
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 300
    pause = 1.0
    while time.monotonic() < deadline:
        if _read_code(sfn, arn) == "StateMachineDoesNotExist":
            return
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError("DeleteStateMachine had not taken effect after 300 s")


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
