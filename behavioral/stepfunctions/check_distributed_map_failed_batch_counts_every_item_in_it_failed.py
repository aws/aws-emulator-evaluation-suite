"""distributed-map-failed-batch-counts-every-item-in-it-failed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distributed-map-failed-batch-counts-every-item-in-it-failed"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_BATCH = 2
_PARCELS = [{"label": f"parcel-{n}", "damaged": n == 3} for n in range(6)]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _definition() -> dict:
    """Batches of two parcels per child; a child fails when any parcel in its batch is damaged."""
    return {
        "StartAt": "Inspect",
        "States": {
            "Inspect": {
                "Type": "Map",
                "ItemsPath": "$.parcels",
                "MaxConcurrency": 3,
                "ToleratedFailurePercentage": 100,
                "ItemBatcher": {"MaxItemsPerBatch": _BATCH},
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
                    "StartAt": "EachParcel",
                    "States": {
                        "EachParcel": {
                            "Type": "Map",
                            "ItemsPath": "$.Items",
                            "ItemProcessor": {
                                "ProcessorConfig": {"Mode": "INLINE"},
                                "StartAt": "Grade",
                                "States": {
                                    "Grade": {
                                        "Type": "Choice",
                                        "Choices": [{"Variable": "$.damaged",
                                                     "BooleanEquals": True, "Next": "Reject"}],
                                        "Default": "Accept",
                                    },
                                    "Reject": {"Type": "Fail", "Error": "Parcel.Damaged",
                                               "Cause": "a damaged parcel"},
                                    "Accept": {"Type": "Pass", "End": True},
                                },
                            },
                            "End": True,
                        }
                    },
                },
                "End": True,
            }
        },
    }


def _make_role(ctx, iam, sm_name: str) -> tuple[str, str]:
    """A role that lets Step Functions start and read this machine's child executions."""
    name = ctx.unique_name("sim2real-dmap-batch-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = f"arn:{arn.split(':')[1]}:states:{ctx.region}:{ctx.account}"
    sm_arn = f"{base}:stateMachine:{sm_name}"
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": f"{base}:execution:{sm_name}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="children", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="children"), "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new role is assumable; the runs below still retry.
    time.sleep(10)
    return arn, sm_arn


def _finish(sfn, execution_arn: str) -> None:
    """Stop the execution if it still runs, then wait for each of its Map Runs to end."""
    try:
        sfn.stop_execution(executionArn=execution_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise
    for mr in sfn.list_map_runs(executionArn=execution_arn)["mapRuns"]:
        _wait_for(lambda a=mr["mapRunArn"]: sfn.describe_map_run(mapRunArn=a)["status"],
                  lambda s: s != "RUNNING", "the Map Run's end", 120)


def _execute(ctx, sfn, sm_arn: str):
    """Run the parcels to the end, re-running only while the new role is not yet usable."""
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=sm_arn,
                                  input=json.dumps({"parcels": _PARCELS}))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _finish(sfn, a))
        desc = _wait_for(lambda a=arn: sfn.describe_execution(executionArn=a),
                         lambda d: d["status"] != "RUNNING", "the execution's end", 240)
        cause = desc.get("cause") or ""
        if desc["status"] != "FAILED" or not ("assume" in cause or "authorized" in cause):
            return arn, desc
        time.sleep(min(2 ** attempt, 10))
    return arn, desc


def _children(sfn, map_run: str, status: str) -> list[dict]:
    pages = sfn.get_paginator("list_executions").paginate(mapRunArn=map_run, statusFilter=status)
    return [e for page in pages for e in page["executions"]]


def _delete_machine(sfn, arn: str, budget_s: float = 50) -> None:
    """Delete the state machine and wait until a read no longer finds it, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still readable with status {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With item batching, one damaged parcel fails its whole child execution, so the Map Run
    counts every item of that batch Failed and the items of the other batches Succeeded.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-examine-map-run.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sm_name = ctx.unique_name("sim2real-dmap-batch-")
    role_arn, sm_arn = _make_role(ctx, iam, sm_name)
    for attempt in range(10):
        try:
            created = sfn.create_state_machine(
                name=sm_name, roleArn=role_arn, definition=json.dumps(_definition()),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=created: _delete_machine(sfn, a))
    assert created == sm_arn, f"state machine ARN was {created!r}, expected {sm_arn!r}"

    execution, desc = _execute(ctx, sfn, created)
    assert desc["status"] == "SUCCEEDED", (
        f"a fully tolerated Map ended {desc['status']!r}: {desc.get('cause')!r}")
    runs = sfn.list_map_runs(executionArn=execution)["mapRuns"]
    assert len(runs) == 1, f"the execution listed {len(runs)} Map Runs, expected 1"
    map_run = runs[0]["mapRunArn"]
    mr = _wait_for(lambda: sfn.describe_map_run(mapRunArn=map_run),
                   lambda d: d["status"] != "RUNNING", "the Map Run's end", 60)
    assert mr["status"] == "SUCCEEDED", f"the Map Run ended {mr['status']!r}"

    damaged = sum(p["damaged"] for p in _PARCELS)
    batches = len(_PARCELS) // _BATCH
    items = {k: mr["itemCounts"][k] for k in ("total", "succeeded", "failed", "pending",
                                               "aborted", "timedOut")}
    want_items = {"total": len(_PARCELS), "succeeded": len(_PARCELS) - _BATCH * damaged,
                  "failed": _BATCH * damaged, "pending": 0, "aborted": 0, "timedOut": 0}
    assert items == want_items, f"Map Run item counts were {items!r}, expected {want_items!r}"
    runs_ = {k: mr["executionCounts"][k] for k in ("total", "succeeded", "failed")}
    want_runs = {"total": batches, "succeeded": batches - damaged, "failed": damaged}
    assert runs_ == want_runs, (
        f"Map Run execution counts were {runs_!r}, expected {want_runs!r}")

    failed = _children(sfn, map_run, "FAILED")
    assert len(failed) == damaged, f"{len(failed)} FAILED children listed, expected {damaged}"
    batch = json.loads(sfn.describe_execution(executionArn=failed[0]["executionArn"])["input"])
    labels = sorted(p["label"] for p in batch["Items"])
    assert len(labels) == _BATCH and any(p["damaged"] for p in batch["Items"]), (
        f"the failed child's batch was {labels!r}, expected {_BATCH} parcels incl. the damaged one")
    passed = _children(sfn, map_run, "SUCCEEDED")
    seen = sorted(p["label"] for c in passed for p in json.loads(
        sfn.describe_execution(executionArn=c["executionArn"])["input"])["Items"])
    rest = sorted(p["label"] for p in _PARCELS if p["label"] not in labels)
    assert seen == rest, f"succeeded children held parcels {seen!r}, expected {rest!r}"

    # A state machine whose executions ran a distributed Map deletes in the background; its role
    # stays until a read no longer finds it.
    _delete_machine(sfn, created, budget_s=240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
