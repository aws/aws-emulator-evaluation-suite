"""sdk-start-then-describe-poll-loop-reads-child-succeeded."""
from __future__ import annotations

import json
import re
import time
from datetime import timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-start-then-describe-poll-loop-reads-child-succeeded"
GROUP = "service-integrations"
SERVICES = ["stepfunctions"]

_EXEC_ARN = re.compile(
    r"^arn:aws[a-z-]*:states:([a-z0-9-]+):(\d{12}):execution:([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$"
)
_SM_ARN = re.compile(r"^arn:aws[a-z-]*:states:([a-z0-9-]+):(\d{12}):stateMachine:([A-Za-z0-9_-]+)$")

_ISO_MS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_DESCRIBE_MEMBERS = {
    "ExecutionArn", "Input", "InputDetails", "Name", "Output", "OutputDetails", "RedriveCount",
    "RedriveStatus", "RedriveStatusReason", "StartDate", "StateMachineArn", "Status", "StopDate",
}


def _iso_ms(value) -> str:
    """A timestamp as the SDK integrations render it: UTC, milliseconds, trailing Z."""
    utc = value.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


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


def _make_role(ctx, statements: list) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfnpoll-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="poll-child",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="poll-child"), "NoSuchEntity"
    ))
    return arn


def _delete_machine(ctx, sfn, arn: str) -> None:
    """Delete the idle machine and poll until it reads DELETING or absent."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return
        raise
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 60.0) - 5.0)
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
            raise AssertionError(f"state machine still {status!r} after DeleteStateMachine")
        time.sleep(2.0)


def _create_machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """CreateStateMachine, retried while the new role is not yet assumable; registers its delete."""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    ctx.on_cleanup(lambda a=arn: _delete_machine(ctx, sfn, a))
    m = _SM_ARN.match(arn)
    assert m and m.group(1) == ctx.region and m.group(3) == name, (
        f"stateMachineArn has an unexpected shape: {arn!r}"
    )
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _wait_execution(ctx, sfn, arn: str) -> dict:
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 120.0) - 30.0)
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at the deadline: {desc['status']!r}")
        time.sleep(1.0)


def _run_parent(ctx, sfn, parent_arn: str, parent_name: str) -> tuple[str, dict, set]:
    """Start the parent and wait; a run refused only because the new role is not yet assumable
    is started again, at most 6 times. Also returns the children such refused runs started."""
    strays: set = set()
    for attempt in range(6):
        exec_arn = sfn.start_execution(stateMachineArn=parent_arn, input="{}")["executionArn"]
        ctx.on_cleanup(lambda a=exec_arn: _stop_if_running(sfn, a))
        em = _EXEC_ARN.match(exec_arn)
        assert em and em.group(3) == parent_name, (
            f"executionArn has an unexpected shape: {exec_arn!r}"
        )
        done = _wait_execution(ctx, sfn, exec_arn)
        propagating = done["status"] == "FAILED" and "is not authorized to assume the provided role" in (
            done.get("cause") or ""
        )
        if not propagating or attempt == 5:
            return exec_arn, done, strays
        for e in _history(sfn, exec_arn):
            d = e.get("taskSucceededEventDetails") or {}
            if d.get("resource") == "startExecution":
                strays.add(json.loads(d["output"])["ExecutionArn"])
        time.sleep(min(3.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _history(sfn, arn: str) -> list:
    pages = sfn.get_paginator("get_execution_history").paginate(executionArn=arn)
    return [e for page in pages for e in page["events"]]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A parent that starts a one-Pass child through the aws-sdk startExecution integration, waits,
    then polls it with aws-sdk describeExecution sees SUCCEEDED and succeeds;
    both task results carry the SDK's PascalCase members and the child's real output.
    """
    sfn = ctx.client("stepfunctions")
    child_name = ctx.unique_name("sim2real-sfnpoll-child-")
    parent_name = ctx.unique_name("sim2real-sfnpoll-parent-")
    marker = ctx.unique_name("m-")
    partition_region_account = f"{ctx.region}:{ctx.account}"
    role_arn = _make_role(ctx, [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"arn:aws:states:{partition_region_account}:stateMachine:{child_name}"},
        {"Effect": "Allow", "Action": "states:DescribeExecution",
         "Resource": f"arn:aws:states:{partition_region_account}:execution:{child_name}:*"},
    ])

    child_arn = _create_machine(ctx, sfn, child_name, {
        "StartAt": "Emit",
        "States": {"Emit": {"Type": "Pass", "Result": {"marker": marker}, "End": True}},
    }, role_arn)

    parent_arn = _create_machine(ctx, sfn, parent_name, {
        "StartAt": "StartChild",
        "States": {
            "StartChild": {
                "Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sfn:startExecution",
                "Parameters": {"StateMachineArn": child_arn}, "ResultPath": "$.started",
                "Next": "PauseBeforePoll",
            },
            "PauseBeforePoll": {"Type": "Wait", "Seconds": 2, "Next": "Describe"},
            "Describe": {
                "Type": "Task", "Resource": "arn:aws:states:::aws-sdk:sfn:describeExecution",
                "Parameters": {"ExecutionArn.$": "$.started.ExecutionArn"},
                "ResultPath": "$.child", "Next": "Route",
            },
            "Route": {
                "Type": "Choice",
                "Choices": [
                    {"Variable": "$.child.Status", "StringEquals": "SUCCEEDED", "Next": "Done"},
                    {"Variable": "$.child.Status", "StringEquals": "RUNNING",
                     "Next": "PauseBeforePoll"},
                ],
                "Default": "ChildNotSucceeded",
            },
            "Done": {"Type": "Succeed"},
            "ChildNotSucceeded": {"Type": "Fail", "Error": "ChildNotSucceeded"},
        },
    }, role_arn)

    exec_arn, done, strays = _run_parent(ctx, sfn, parent_arn, parent_name)
    assert done["status"] == "SUCCEEDED", (
        f"parent ended {done['status']!r}: {done.get('error')!r} {done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    assert set(out) == {"started", "child"}, f"parent output members were {sorted(out)!r}"

    started = out["started"]
    assert set(started) == {"ExecutionArn", "StartDate"}, (
        f"startExecution task result members were {sorted(started)!r}"
    )
    child_exec = started["ExecutionArn"]
    cm = _EXEC_ARN.match(child_exec)
    assert cm and cm.group(1) == ctx.region and cm.group(3) == child_name, (
        f"started.ExecutionArn has an unexpected shape: {child_exec!r}"
    )
    assert _ISO_MS.match(started["StartDate"]), (
        f"started.StartDate is not an ISO-8601 UTC timestamp with milliseconds: "
        f"{started['StartDate']!r}"
    )

    child = out["child"]
    assert set(child) == _DESCRIBE_MEMBERS, (
        f"describeExecution task result members were {sorted(child)!r}, "
        f"expected {sorted(_DESCRIBE_MEMBERS)!r}"
    )
    fixed = {k: child[k] for k in ("Status", "Input", "InputDetails", "OutputDetails",
                                   "RedriveCount", "RedriveStatus", "RedriveStatusReason")}
    assert fixed == {
        "Status": "SUCCEEDED", "Input": "{}", "InputDetails": {"Included": True},
        "OutputDetails": {"Included": True}, "RedriveCount": 0,
        "RedriveStatus": "NOT_REDRIVABLE",
        "RedriveStatusReason": "Execution is SUCCEEDED and cannot be redriven",
    }, f"describeExecution task result fixed members were {fixed!r}"
    related = (child["ExecutionArn"], child["StateMachineArn"], child["Name"], child["StartDate"])
    assert related == (child_exec, child_arn, cm.group(4), started["StartDate"]), (
        "describeExecution result does not name the started child execution: "
        f"{related!r} vs started {started!r}"
    )
    assert json.loads(child["Output"]) == {"marker": marker}, (
        f"child Output was {child['Output']!r}, expected the Pass result with this run's marker"
    )
    assert _ISO_MS.match(child["StopDate"]) and child["StopDate"] >= child["StartDate"], (
        f"StopDate {child['StopDate']!r} is not an ISO-8601 instant at or after "
        f"StartDate {child['StartDate']!r}"
    )

    direct = sfn.describe_execution(executionArn=child_exec)
    assert (direct["status"], _iso_ms(direct["startDate"]), _iso_ms(direct["stopDate"])) == (
        "SUCCEEDED", child["StartDate"], child["StopDate"]
    ), f"a direct DescribeExecution of the child disagrees: {direct['status']!r} {direct!r}"

    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=child_arn)
    listed = {e["executionArn"] for page in pages for e in page["executions"]}
    assert listed == {child_exec} | strays, (
        f"the child machine lists {sorted(listed)!r}, expected the started child "
        f"plus {len(strays)} started by runs the new role refused"
    )

    events = _history(sfn, exec_arn)
    succeeded = [
        e["taskSucceededEventDetails"] for e in events if e["type"] == "TaskSucceeded"
    ]
    by_resource = [(d["resourceType"], d["resource"]) for d in succeeded]
    starts = by_resource.count(("aws-sdk:sfn", "startExecution"))
    polls = by_resource.count(("aws-sdk:sfn", "describeExecution"))
    assert starts == 1 and polls >= 1 and starts + polls == len(by_resource), (
        f"TaskSucceeded events by resource were {by_resource!r}: expected one startExecution "
        "and at least one describeExecution"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
