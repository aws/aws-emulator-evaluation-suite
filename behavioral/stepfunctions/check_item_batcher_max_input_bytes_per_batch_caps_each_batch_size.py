"""item-batcher-max-input-bytes-per-batch-caps-each-batch-size."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "item-batcher-max-input-bytes-per-batch-caps-each-batch-size"
GROUP = "distributed_map"
SERVICES = ["stepfunctions"]

_BYTE_CAP = 300
_PARCELS = [{"id": f"parcel-{n:02d}", "pad": "q" * 100} for n in range(8)]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, fallback: float = 240.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _make_role(ctx) -> str:
    """An execution role allowed to start and watch its own distributed map children."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-bytebatch-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", "the new role's ARN is not role/<name>"
    scope = f"arn:aws:states:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "states:StartExecution",
         "Resource": f"{scope}:stateMachine:sim2real-sfn-bytebatch-*"},
        {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
         "Resource": f"{scope}:execution:sim2real-sfn-bytebatch-*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="children", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="children"), "NoSuchEntity"))
    return arn


def _gone(sfn, arn: str, ctx) -> None:
    """Delete the state machine and wait until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # a deleted state machine stays DELETING for minutes; its role is removed only after it is gone
    deadline = time.monotonic() + 250.0
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(5)  # poll-interval: a delete that takes minutes, read every few seconds
    raise AssertionError("state machine still described 250 s after its delete")


def _create_machine(ctx, sfn, definition: dict, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-bytebatch-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # a new role is refused until Step Functions can assume it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _gone(sfn, a, ctx))
    assert arn == f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{name}", (
        "the new state machine's ARN is not stateMachine:<name>")
    return arn


def _execute(ctx, sfn, sm_arn: str, payload: dict) -> tuple[str, dict]:
    """Run one execution to its end, starting again only while the new role cannot be assumed."""
    for attempt in range(6):
        arn = sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps(payload))["executionArn"]
        ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a, ctx))
        prefix = sm_arn.replace(":stateMachine:", ":execution:", 1)
        assert re.fullmatch(re.escape(prefix) + r":[0-9a-f-]{36}", arn), (
            "the execution ARN is not execution:<machine>:<generated name>")
        exe = _finish(sfn, arn, ctx)
        if exe["status"] != "FAILED" or "not authorized to assume" not in (exe.get("cause") or ""):
            return arn, exe
        if attempt < 5:
            time.sleep(min(2 ** (attempt + 1), 10))
    return arn, exe


def _stop_if_running(sfn, arn: str, ctx) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    _finish(sfn, arn, ctx)


def _finish(sfn, arn: str, ctx) -> dict:
    deadline = time.monotonic() + max(10.0, min(200.0, _left(ctx) - 30))
    while True:
        exe = sfn.describe_execution(executionArn=arn)
        if exe["status"] != "RUNNING":
            return exe
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {exe['status']!r}")
        time.sleep(2)


def _distributed_map(batcher: dict, result_path: str, child: str, nxt: str | None) -> dict:
    state = {
        "Type": "Map",
        "ItemsPath": "$.parcels",
        "MaxConcurrency": 8,
        "ItemBatcher": batcher,
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "STANDARD"},
            "StartAt": child,
            "States": {child: {
                "Type": "Pass",
                "Parameters": {"ids.$": "$.Items[*].id"},
                "End": True,
            }},
        },
        "ResultPath": result_path,
    }
    if nxt:
        state["Next"] = nxt
    else:
        state["End"] = True
    return state


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ItemBatcher MaxInputBytesPerBatch splits a Map's items into batches that each stay under the
    byte cap and together hold every item once; the same items with only a count cap ride one batch.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itembatcher.html
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _make_role(ctx)
    definition = {
        "StartAt": "ByBytes",
        "States": {
            "ByBytes": _distributed_map({"MaxInputBytesPerBatch": _BYTE_CAP}, "$.by_bytes",
                                        "TallyBytes", "ByCount"),
            "ByCount": _distributed_map({"MaxItemsPerBatch": len(_PARCELS)}, "$.by_count",
                                        "TallyCount", None),
        },
    }
    sm_arn = _create_machine(ctx, sfn, definition, role_arn)

    exe_arn, exe = _execute(ctx, sfn, sm_arn, {"parcels": _PARCELS})
    assert exe["status"] == "SUCCEEDED", (
        f"execution ended {exe['status']!r}: {exe.get('error')!r} {exe.get('cause')!r}")
    out = json.loads(exe["output"])

    want = sorted(p["id"] for p in _PARCELS)
    # every item serialises to the same length, so a batch fills with as many as the cap allows
    per_batch = _BYTE_CAP // len(json.dumps(_PARCELS[0], separators=(",", ":")))
    ids = [p["id"] for p in _PARCELS]
    packed = [ids[i:i + per_batch] for i in range(0, len(ids), per_batch)]
    by_bytes = [b["ids"] for b in out["by_bytes"]]
    assert sorted(sorted(b) for b in by_bytes) == packed, (
        f"the {_BYTE_CAP}-byte cap split the items into {by_bytes!r}; expected consecutive "
        f"batches of {per_batch}, {packed!r}")

    by_count = [b["ids"] for b in out["by_count"]]
    assert [sorted(b) for b in by_count] == [want], (
        f"with only MaxItemsPerBatch={len(_PARCELS)} the items came in batches {by_count!r}, "
        f"expected one batch of all {len(_PARCELS)}")

    runs = sfn.list_map_runs(executionArn=exe_arn)["mapRuns"]
    run_prefix = sm_arn.replace(":stateMachine:", ":mapRun:", 1) + "/"
    shapes = [bool(re.fullmatch(re.escape(run_prefix) + r"[A-Za-z0-9_-]+:[0-9a-f-]{36}",
                                r["mapRunArn"])) for r in runs]
    assert shapes == [True, True], (
        f"the execution listed {len(runs)} Map Runs with ARN shapes {shapes!r}; expected two "
        "mapRun:<machine>/<map label>:<id> ARNs")
    counts = sorted(
        sfn.describe_map_run(mapRunArn=r["mapRunArn"])["executionCounts"]["total"] for r in runs)
    assert counts == sorted([len(by_bytes), 1]), (
        f"the two Map Runs counted {counts!r} child executions; the outputs showed "
        f"{len(by_bytes)} byte-capped batches and one count-capped batch")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
