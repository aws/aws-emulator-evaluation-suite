"""list-map-run-children-redrive-filter-outside-enum-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-map-run-children-redrive-filter-outside-enum-rejected"
GROUP = "map-run-listing"
SERVICES = ["stepfunctions"]

_LABEL = "fanout"
_ITEMS = [{"n": 4}, {"n": 9}, {"n": 15}]
_BAD_FILTER = "not_redriven"

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# A Distributed Map over the input's items; each child adds 100 to its item and tags it.
_DEFINITION = json.dumps({
    "StartAt": "Spread",
    "States": {
        "Spread": {
            "Type": "Map",
            "Label": _LABEL,
            "ItemsPath": "$.items",
            "MaxConcurrency": 3,
            "ItemProcessor": {
                "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                "StartAt": "Lift",
                "States": {
                    "Lift": {
                        "Type": "Pass",
                        "Parameters": {"n.$": "$.n", "lifted.$": "States.MathAdd($.n, 100)"},
                        "End": True,
                    }
                },
            },
            "End": True,
        }
    },
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _machine(sfn, name: str, role_arn: str) -> str:
    """Create the machine, retrying while the new role is not yet assumable by the service."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_DEFINITION, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 15.0)
    raise AssertionError("unreachable")


def _retire(sfn, arn: str) -> None:
    """Delete the idle machine and wait until it reads DELETING or is gone, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    for attempt in range(12):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(min(2 ** attempt, 5))
    raise AssertionError("the state machine neither read DELETING nor went away after its delete")


def _stop_if_running(sfn, execution_arn: str) -> None:
    """Stop the parent run if it is still going, so no child outlives the check."""
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _until_done(ctx, sfn, execution_arn: str) -> dict:
    """Poll DescribeExecution until the run leaves RUNNING, within the time the check has left."""
    while ctx.time_left() > 20:
        found = sfn.describe_execution(executionArn=execution_arn)
        if found["status"] != "RUNNING":
            return found
        time.sleep(2)
    raise AssertionError("the parent execution was still RUNNING when the check ran out of time")


def _children(sfn, map_run_arn: str, **filters) -> list[dict]:
    """Every child execution ListExecutions reports for the Map Run under ``filters``."""
    pages = sfn.get_paginator("list_executions").paginate(mapRunArn=map_run_arn, **filters)
    return [e for page in pages for e in page["executions"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListExecutions on a Map Run refuses a redriveFilter outside REDRIVEN and NOT_REDRIVEN, while
    NOT_REDRIVEN lists every child the run started and REDRIVEN lists none of them.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_ListExecutions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    unchecked = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    machine = ctx.unique_name("sim2real-sfn-mrfilter-")
    role = ctx.unique_name("sim2real-sfn-mrfilter-")
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="map-run-children",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "states:StartExecution",
                 "Resource": f"{prefix}:stateMachine:{machine}"},
                {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
                 "Resource": f"{prefix}:execution:{machine}*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="map-run-children"),
        "NoSuchEntity",
    ))

    machine_arn = _machine(sfn, machine, role_arn)
    ctx.on_cleanup(_teardown(lambda a=machine_arn: _retire(sfn, a), "StateMachineDoesNotExist"))
    assert machine_arn == f"{prefix}:stateMachine:{machine}", (
        f"CreateStateMachine returned an ARN of unexpected shape: {machine_arn!r}"
    )

    # A new role can be accepted by CreateStateMachine before the Map Run can assume it; the
    # parent is then started afresh, a bounded number of times, only for that refusal.
    for attempt in range(6):
        execution_arn = sfn.start_execution(
            stateMachineArn=machine_arn, name=f"parent-{attempt}",
            input=json.dumps({"items": _ITEMS}),
        )["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=execution_arn: _stop_if_running(sfn, a),
                                 "ExecutionDoesNotExist"))
        assert execution_arn == f"{prefix}:execution:{machine}:parent-{attempt}", (
            f"StartExecution returned an ARN of unexpected shape: {execution_arn!r}"
        )
        done = _until_done(ctx, sfn, execution_arn)
        if "failed to assume the provided role" not in (done.get("cause") or ""):
            break
        time.sleep(min(5 * 2 ** attempt, 30))
    assert done["status"] == "SUCCEEDED", (
        f"the parent run ended {done['status']!r} with error {done.get('error')!r}, "
        "expected 'SUCCEEDED'"
    )
    expected_output = [{"n": i["n"], "lifted": i["n"] + 100} for i in _ITEMS]
    assert json.loads(done["output"]) == expected_output, (
        f"the Map returned {done['output']!r}, expected {expected_output!r} in item order"
    )

    runs = [m["mapRunArn"] for m in sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]]
    assert len(runs) == 1, f"the parent run lists {len(runs)} Map Runs, expected exactly one"
    map_run_arn = runs[0]
    shape = rf"^{re.escape(f'{prefix}:mapRun:{machine}/{_LABEL}:')}[0-9a-f-]{{36}}$"
    assert re.match(shape, map_run_arn), f"the Map Run ARN has an unexpected shape: {map_run_arn!r}"

    got = _refused(lambda: unchecked.list_executions(mapRunArn=map_run_arn,
                                                     redriveFilter=_BAD_FILTER))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{_BAD_FILTER}' at 'redriveFilter' failed to satisfy "
        "constraint: Member must satisfy enum value set: [NOT_REDRIVEN, REDRIVEN]",
    )
    assert got == expected, f"redriveFilter={_BAD_FILTER!r} was answered {got!r}, expected {expected!r}"

    # The listing is eventually consistent; poll until every child appears under NOT_REDRIVEN
    # and reads SUCCEEDED, then grade that converged snapshot.
    while True:
        fresh = _children(sfn, map_run_arn, redriveFilter="NOT_REDRIVEN")
        if len(fresh) == len(_ITEMS) and all(c["status"] == "SUCCEEDED" for c in fresh):
            break
        if ctx.time_left() < 20:
            break
        time.sleep(2)
    assert len(fresh) == len(_ITEMS), (
        f"NOT_REDRIVEN lists {len(fresh)} children of the Map Run, expected {len(_ITEMS)}"
    )
    child_shape = rf"^{re.escape(f'{prefix}:execution:{machine}/{_LABEL}:')}[0-9a-f-]{{36}}$"
    for child in fresh:
        assert re.match(child_shape, child["executionArn"]), (
            f"a child execution ARN has an unexpected shape: {child['executionArn']!r}"
        )
        assert (child["status"], child["mapRunArn"]) == ("SUCCEEDED", map_run_arn), (
            f"a NOT_REDRIVEN child reads status {child['status']!r} under another or no Map Run"
        )
        assert child["redriveCount"] == 0, (
            f"a NOT_REDRIVEN child carries redriveCount {child['redriveCount']!r}"
        )

    # Each listed child ran exactly one item: their inputs together are the items fed in.
    fed = sorted(json.loads(sfn.describe_execution(executionArn=c["executionArn"])["input"])["n"]
                 for c in fresh)
    assert fed == sorted(i["n"] for i in _ITEMS), (
        f"the listed children ran items {fed!r}, expected {sorted(i['n'] for i in _ITEMS)!r}"
    )

    redriven = _children(sfn, map_run_arn, redriveFilter="REDRIVEN")
    assert redriven == [], (
        f"REDRIVEN lists {len(redriven)} children though none was redriven: "
        f"{[c['status'] for c in redriven]!r}"
    )

    everything = {c["executionArn"] for c in _children(sfn, map_run_arn)}
    assert everything == {c["executionArn"] for c in fresh}, (
        f"the unfiltered listing holds {len(everything)} children, not the {len(fresh)} NOT_REDRIVEN lists"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
