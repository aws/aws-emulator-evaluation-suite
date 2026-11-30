"""stopping-parent-execution-ends-distributed-map-run-aborted."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopping-parent-execution-ends-distributed-map-run-aborted"
GROUP = "distributed-map"
SERVICES = ["stepfunctions"]

_ITEMS = 3
_PARK_S = 900


_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value, pattern: str, what: str) -> str:
    """Return ``value`` once it fully matches ``pattern``, so a malformed id fails where it is minted."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have the shape {pattern}: "
        f"{type(value).__name__} of {len(str(value))} chars, {str(value).count(':')} colons")
    return value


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


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _stop_if_running(sfn, execution_arn: str) -> None:
    if sfn.describe_execution(executionArn=execution_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=execution_arn)


def _map_runs(sfn, execution_arn: str) -> list:
    runs = []
    for page in sfn.get_paginator("list_map_runs").paginate(executionArn=execution_arn):
        runs.extend(page["mapRuns"])
    return runs


def _children(sfn, map_run_arn: str) -> list:
    found = []
    for page in sfn.get_paginator("list_executions").paginate(mapRunArn=map_run_arn):
        found.extend(page["executions"])
    return found


def _history_types(sfn, execution_arn: str) -> list:
    types = []
    for page in sfn.get_paginator("get_execution_history").paginate(executionArn=execution_arn):
        types.extend(e["type"] for e in page["events"])
    return types


def _role(ctx, iam, sm_name: str) -> str:
    """The execution role a Distributed Map needs to start and stop its own child executions."""
    name = ctx.unique_name("sim2real-sfn-mra-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    prefix = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{prefix}:stateMachine:{sm_name}"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{prefix}:execution:{sm_name}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="map-children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="map-children"), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Stopping the execution that owns a running Distributed Map ends its map run ABORTED,
    aborts every child execution, and counts each child as aborted, while a twin run succeeds.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    sm_name = ctx.unique_name("sim2real-sfn-mra-sm-")[:80]
    role_arn = _role(ctx, iam, sm_name)
    # fixed-wait: IAM propagation exposes no condition to poll; the bounded retry at first use decides.
    time.sleep(8)

    definition = {"StartAt": "Fan", "States": {"Fan": {
        "Type": "Map", "ItemsPath": "$.items", "End": True,
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
            "StartAt": "Park",
            "States": {"Park": {"Type": "Wait", "SecondsPath": "$.park", "End": True}}}}}}
    for attempt in range(8):
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn),
                             "StateMachineDoesNotExist"))
    prefix = f"arn:aws:states:{re.escape(ctx.region)}:{ctx.account}"
    _shaped(sm_arn, f"{prefix}:stateMachine:{re.escape(sm_name)}", "stateMachineArn")

    def start(park: int) -> str:
        arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(
            {"items": [{"park": park, "n": i} for i in range(_ITEMS)]}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: _stop_if_running(sfn, a), "ExecutionDoesNotExist"))
        return _shaped(arn, f"{prefix}:execution:{re.escape(sm_name)}:{_UUID}", "executionArn")

    map_run_shape = f"{prefix}:mapRun:{re.escape(sm_name)}/{_UUID}:{_UUID}"

    # Twin control: the same map over items that finish at once ends SUCCEEDED.
    for attempt in range(5):
        ok_arn = start(0)
        ok = _until(lambda: sfn.describe_execution(executionArn=ok_arn),
                    lambda d: d["status"] != "RUNNING", "control execution terminal", 180)
        if ok["status"] == "SUCCEEDED" or attempt == 4:
            break
        time.sleep(2 ** min(attempt, 3))
    assert ok["status"] == "SUCCEEDED", (
        f"control execution ended {ok['status']!r}: {ok.get('error')!r} {ok.get('cause')!r}")
    ok_runs = _map_runs(sfn, ok_arn)
    assert len(ok_runs) == 1, f"control execution listed {len(ok_runs)} map runs, expected 1"
    ok_run_arn = _shaped(ok_runs[0]["mapRunArn"], map_run_shape, "control mapRunArn")
    ok_run = _until(lambda: sfn.describe_map_run(mapRunArn=ok_run_arn),
                    lambda d: d["executionCounts"]["succeeded"] == _ITEMS,
                    "control map run counting every child succeeded", 60)
    assert ok_run["status"] == "SUCCEEDED", f"control map run status {ok_run['status']!r}"
    assert ok_run["executionCounts"]["aborted"] == 0, (
        f"control map run counted aborted children: {ok_run['executionCounts']!r}")

    held_arn = start(_PARK_S)
    run_arn = _until(lambda: _map_runs(sfn, held_arn), lambda r: len(r) == 1,
                     "one map run listed for the held execution", 120)[0]["mapRunArn"]
    _shaped(run_arn, map_run_shape, "held mapRunArn")
    # Stop only once every child exists, so the abort has children to end.
    _until(lambda: _children(sfn, run_arn), lambda c: len(c) == _ITEMS,
           f"{_ITEMS} child executions started", 120)
    sfn.stop_execution(executionArn=held_arn, error="Halted", cause="parent stopped by caller")

    held = _until(lambda: sfn.describe_execution(executionArn=held_arn),
                  lambda d: d["status"] != "RUNNING", "held execution terminal", 120)
    assert held["status"] == "ABORTED", f"stopped parent ended {held['status']!r}"

    aborted = _until(lambda: sfn.describe_map_run(mapRunArn=run_arn),
                     lambda d: d["status"] != "RUNNING", "map run terminal", 300)
    assert aborted["status"] == "ABORTED", (
        f"the map run of a stopped parent ended {aborted['status']!r}, expected ABORTED")
    stop, begin = aborted.get("stopDate"), aborted.get("startDate")
    assert isinstance(stop, datetime) and isinstance(begin, datetime), (
        f"an ABORTED map run's startDate/stopDate were {type(begin).__name__}/{type(stop).__name__}")
    assert stop >= begin, f"the map run stopped at {stop.isoformat()} before it started at {begin.isoformat()}"
    assert aborted["executionArn"] == held_arn, "the map run names a different parent execution"

    children = _until(lambda: _children(sfn, run_arn),
                      lambda c: all(x["status"] != "RUNNING" for x in c),
                      "every child execution terminal", 300)
    statuses = sorted(x["status"] for x in children)
    assert statuses == ["ABORTED"] * _ITEMS, f"child statuses were {statuses!r}"

    counted = _until(lambda: sfn.describe_map_run(mapRunArn=run_arn),
                     lambda d: d["executionCounts"]["aborted"] == _ITEMS,
                     "map run counting every child aborted", 120)
    counts = counted["executionCounts"]
    assert (counts["succeeded"], counts["failed"], counts["running"]) == (0, 0, 0), (
        f"an aborted map run's execution counts were {counts!r}")
    assert counted["status"] == "ABORTED", f"map run status moved to {counted['status']!r}"

    types = _history_types(sfn, held_arn)
    assert "MapRunStarted" in types, f"parent history types: {types!r}"
    assert "ExecutionAborted" in types, f"parent history types: {types!r}"
    assert "MapRunSucceeded" not in types and "MapRunFailed" not in types, (
        f"parent history of an aborted map run: {types!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
