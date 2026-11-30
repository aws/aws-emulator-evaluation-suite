"""update-map-run-on-an-aborted-map-run-records-the-limit-without-restarting."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-map-run-on-an-aborted-map-run-records-the-limit-without-restarting"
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


def _role(ctx, iam, sm_name: str) -> str:
    """The execution role a Distributed Map needs to start and stop its own child executions."""
    name = ctx.unique_name("sim2real-sfn-umr-")[:64]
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
    """UpdateMapRun on a map run that has ended ABORTED is accepted and records the new limit,
    yet the run stays ABORTED and starts none of its pending children, while a running twin does.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    sm_name = ctx.unique_name("sim2real-sfn-umr-sm-")[:80]
    role_arn = _role(ctx, iam, sm_name)
    # fixed-wait: IAM propagation exposes no condition to poll; the bounded retry at first use decides.
    time.sleep(8)

    definition = {"StartAt": "Fan", "States": {"Fan": {
        "Type": "Map", "ItemsPath": "$.items", "MaxConcurrency": 1, "End": True,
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
    execution_shape = f"{prefix}:execution:{re.escape(sm_name)}:{_UUID}"
    map_run_shape = f"{prefix}:mapRun:{re.escape(sm_name)}/{_UUID}:{_UUID}"

    def started(execution_arn: str):
        """(map run ARN or None, execution description) once a child runs or the parent ends."""
        def read():
            desc = sfn.describe_execution(executionArn=execution_arn)
            runs = _map_runs(sfn, execution_arn)
            run = _shaped(runs[0]["mapRunArn"], map_run_shape, "mapRunArn") if runs else None
            running = run is not None and sfn.describe_map_run(
                mapRunArn=run)["executionCounts"]["running"] >= 1
            return (run if running else None), desc
        return _until(read, lambda r: r[0] is not None or r[1]["status"] != "RUNNING",
                      "a child running or the parent ended", 240)

    for attempt in range(5):
        held_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(
            {"items": [{"park": _PARK_S, "n": i} for i in range(_ITEMS)]}))["executionArn"]
        ctx.on_cleanup(_teardown(lambda a=held_arn: _stop_if_running(sfn, a),
                                 "ExecutionDoesNotExist"))
        _shaped(held_arn, execution_shape, "held executionArn")
        run_arn, desc = started(held_arn)
        if run_arn or attempt == 4:
            break
        time.sleep(2 ** min(attempt, 3))
    assert run_arn, f"no child ever ran: parent {desc['status']!r} {desc.get('error')!r} {desc.get('cause')!r}"

    # A twin map run that stays RUNNING: its raised limit shows how soon a pending child starts.
    twin_arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(
        {"items": [{"park": _PARK_S, "n": i} for i in range(_ITEMS)]}))["executionArn"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(sfn, twin_arn), "ExecutionDoesNotExist"))
    _shaped(twin_arn, execution_shape, "twin executionArn")
    twin_run, twin_desc = started(twin_arn)
    assert twin_run, f"no twin child ever ran: parent {twin_desc['status']!r} {twin_desc.get('error')!r}"
    _until(lambda: _children(sfn, twin_run), lambda c: len(c) == 1,
           "one listed child on the twin under its limit of 1", 60)

    sfn.stop_execution(executionArn=held_arn)
    ended = _until(lambda: sfn.describe_map_run(mapRunArn=run_arn),
                   lambda d: d["status"] != "RUNNING", "map run terminal", 300)
    assert ended["status"] == "ABORTED", f"map run of a stopped parent ended {ended['status']!r}"
    _until(lambda: _children(sfn, run_arn), lambda c: all(x["status"] != "RUNNING" for x in c),
           "every child execution terminal", 300)
    settled = _until(lambda: sfn.describe_map_run(mapRunArn=run_arn),
                     lambda d: d["executionCounts"]["running"] == 0,
                     "no running child counted on the ended map run", 120)

    before = sorted(x["executionArn"] for x in _children(sfn, run_arn))
    assert 1 <= len(before) < _ITEMS, (
        f"the ended map run started {len(before)} of {_ITEMS} children under a limit of 1")
    counts_before = settled["executionCounts"]

    sfn.update_map_run(mapRunArn=run_arn, maxConcurrency=_ITEMS)
    updated_at = time.monotonic()
    sfn.update_map_run(mapRunArn=twin_run, maxConcurrency=_ITEMS)
    twin_raised_at = time.monotonic()
    # Control: the running twin starts its pending children under the raised limit.
    _until(lambda: _children(sfn, twin_run), lambda c: len(c) == _ITEMS,
           f"{_ITEMS} children on the running twin after its limit was raised", 240)
    latency = time.monotonic() - twin_raised_at

    after = _until(lambda: sfn.describe_map_run(mapRunArn=run_arn),
                   lambda d: d["maxConcurrency"] == _ITEMS,
                   f"maxConcurrency {_ITEMS} on the ended map run", 60)
    assert after["status"] == "ABORTED", f"an update moved an ended map run to {after['status']!r}"
    assert after["stopDate"] == ended["stopDate"], "an update changed the ended map run's stopDate"
    # Hold absence on the ended run for three times the twin's child-start latency.
    hold_until = updated_at + max(3 * latency, 10.0)
    while True:
        children = _children(sfn, run_arn)
        now = sorted(x["executionArn"] for x in children)
        assert now == before, f"child executions went from {len(before)} to {len(now)} after the update"
        statuses = {x["status"] for x in children}
        assert statuses == {"ABORTED"}, f"child statuses after the update: {sorted(statuses)!r}"
        counts = sfn.describe_map_run(mapRunArn=run_arn)["executionCounts"]
        assert counts == counts_before, (
            f"the ended map run's executionCounts went from {counts_before!r} to {counts!r}")
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)
    final = sfn.describe_execution(executionArn=held_arn)
    assert final["status"] == "ABORTED", f"the stopped parent reads {final['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
