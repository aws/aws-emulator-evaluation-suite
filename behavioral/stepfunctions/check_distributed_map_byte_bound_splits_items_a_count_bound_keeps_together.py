"""distributed-map-byte-bound-splits-items-a-count-bound-keeps-together."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'distributed-map-byte-bound-splits-items-a-count-bound-keeps-together'
GROUP = 'distributed-map'
SERVICES = ['stepfunctions']

_ITEM_COUNT = 10
_PAD = "q" * 90
# Each item serializes to about 100 bytes, so four never fit under this bound while one always does.
_BYTE_BOUND = 350
_MOST_PER_BYTE_BATCH = 3
_COUNT_CAP = 100


def _guarded(undo, *gone: str):
    """Wrap ``undo`` so only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return call


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise quoting the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _map_state(label: str, batcher: dict, result_path: str) -> dict:
    return {
        "Type": "Map",
        "Label": label,
        "ItemsPath": "$.items",
        "ItemBatcher": batcher,
        "ItemProcessor": {
            "ProcessorConfig": {"Mode": "DISTRIBUTED", "ExecutionType": "EXPRESS"},
            "StartAt": f"HandBack-{label}",
            "States": {f"HandBack-{label}": {"Type": "Pass", "End": True}},
        },
        "ResultPath": result_path,
    }


def _make_role(ctx, iam, machine_name: str) -> str:
    role_name = ctx.unique_name("sim2real-sfn-batchbytes-")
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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    machine_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{machine_name}"
    child_runs = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine_name}/*"
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["states:StartExecution"], "Resource": [machine_arn]},
            {"Effect": "Allow", "Action": ["states:DescribeExecution", "states:StopExecution"],
             "Resource": [child_runs]},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="child-runs",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_guarded(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName="child-runs"),
        "NoSuchEntity",
    ))
    return arn


def _create_machine(ctx, sfn, name: str, definition: dict, role_arn: str) -> str:
    """Create the machine, retrying only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _delete_machine(sfn, arn: str, budget_s: float = 300.0) -> None:
    """Delete the machine and wait until a read no longer finds it, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {budget_s:.0f}s after its delete")
        time.sleep(2)


def _settle_execution(sfn, arn: str) -> None:
    """Stop the run if it is still going, then wait until it is terminal."""
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)
    deadline = time.monotonic() + 60
    while sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING 60s after StopExecution")
        time.sleep(2)


# What a run reports while the new role's trust or its inline policy has not reached Step Functions.
_NOT_YET_PROPAGATED = (
    "failed to assume the provided role",
    "is not authorized to perform: states:StartExecution",
)


def _run_until_role_is_trusted(ctx, sfn, machine_arn: str, payload: dict):
    """Run to a terminal state; a run that failed only because the new role has not reached
    Step Functions yet is started again, a bounded number of times."""
    pause = 2.0
    for attempt in range(10):
        exec_arn = sfn.start_execution(
            stateMachineArn=machine_arn, input=json.dumps(payload)
        )["executionArn"]
        ctx.on_cleanup(_guarded(lambda a=exec_arn: _settle_execution(sfn, a),
                                "ExecutionDoesNotExist"))
        machine_name = machine_arn.rsplit(":", 1)[-1]
        assert re.fullmatch(
            rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:execution:"
            rf"{re.escape(machine_name)}:[^:]+",
            exec_arn,
        ), f"StartExecution returned executionArn {exec_arn!r}"
        final = _poll(
            lambda a=exec_arn: sfn.describe_execution(executionArn=a),
            lambda d: d["status"] != "RUNNING",
            budget_s=_budget(ctx, 180.0), what="the parent execution",
        )
        cause = final.get("cause") or ""
        if final["status"] != "FAILED" or not any(m in cause for m in _NOT_YET_PROPAGATED):
            return exec_arn, final
        if attempt < 9:
            time.sleep(pause)
            pause = min(pause * 1.5, 15.0)
    return exec_arn, final


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Distributed Map's MaxInputBytesPerBatch splits items a count cap alone keeps in one batch:
    every batch stays under the byte bound, carries the BatchInput, and the items arrive once each.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/input-output-itembatcher.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    machine_name = ctx.unique_name("sim2real-sfn-batchbytes-")
    role_arn = _make_role(ctx, iam, machine_name)

    definition = {
        "StartAt": "BySize",
        "States": {
            "BySize": {
                **_map_state(
                    "bysize",
                    {"MaxItemsPerBatch": _COUNT_CAP, "MaxInputBytesPerBatch": _BYTE_BOUND,
                     "BatchInput": {"lane": "size"}},
                    "$.size_batches",
                ),
                "Next": "ByCount",
            },
            "ByCount": {
                **_map_state(
                    "bycount",
                    {"MaxItemsPerBatch": _COUNT_CAP, "BatchInput": {"lane": "count"}},
                    "$.count_batches",
                ),
                "End": True,
            },
        },
    }
    machine_arn = _create_machine(ctx, sfn, machine_name, definition, role_arn)
    ctx.on_cleanup(_guarded(lambda a=machine_arn: _delete_machine(sfn, a),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:stateMachine:"
        rf"{re.escape(machine_name)}",
        machine_arn,
    ), f"CreateStateMachine returned stateMachineArn {machine_arn!r}"

    items = [{"n": i, "pad": _PAD} for i in range(_ITEM_COUNT)]
    for item in items:
        size = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
        assert size * (_MOST_PER_BYTE_BATCH + 1) > _BYTE_BOUND and size < _BYTE_BOUND // 2, (
            f"an item serializes to {size} bytes, outside the sizes the byte bound was chosen for"
        )
    exec_arn, final = _run_until_role_is_trusted(ctx, sfn, machine_arn, {"items": items})
    assert final["status"] == "SUCCEEDED", (
        f"the parent execution ended {final['status']!r}: "
        f"{final.get('error')!r} {final.get('cause')!r}"
    )
    output = json.loads(final["output"])

    count_batches = output["count_batches"]
    assert count_batches == [{"BatchInput": {"lane": "count"}, "Items": items}], (
        f"with only MaxItemsPerBatch={_COUNT_CAP}, the ten items were handed out as "
        f"{[len(b.get('Items', [])) for b in count_batches]!r} batches, expected one batch of all"
    )

    size_batches = output["size_batches"]
    sizes = [len(b.get("Items", [])) for b in size_batches]
    assert all(1 <= s <= _MOST_PER_BYTE_BATCH for s in sizes), (
        f"under MaxInputBytesPerBatch={_BYTE_BOUND} the batches held {sizes!r} items; "
        f"no batch may be empty or hold more than {_MOST_PER_BYTE_BATCH}"
    )
    assert len(size_batches) >= 4 and max(sizes) >= 2, (
        f"under MaxInputBytesPerBatch={_BYTE_BOUND} the batches held {sizes!r} items; "
        "expected the bound to split the ten items into several batches that each pack "
        "more than one item where two fit"
    )
    item_bytes = [len(json.dumps(b["Items"], separators=(",", ":")).encode("utf-8"))
                  for b in size_batches]
    assert all(n <= _BYTE_BOUND for n in item_bytes), (
        f"the byte-bounded batches' items serialize to {item_bytes!r} bytes, "
        f"over the {_BYTE_BOUND}-byte bound"
    )
    lanes = [b.get("BatchInput") for b in size_batches]
    assert lanes == [{"lane": "size"}] * len(size_batches), (
        f"the byte-bounded batches carried BatchInput {lanes!r}"
    )
    delivered = sorted((it["n"] for b in size_batches for it in b["Items"]))
    assert delivered == list(range(_ITEM_COUNT)), (
        f"the byte-bounded batches delivered item numbers {delivered!r}, expected each of "
        f"0..{_ITEM_COUNT - 1} once"
    )
    assert all(it == items[it["n"]] for b in size_batches for it in b["Items"]), (
        "a byte-bounded batch handed a child an item that differs from the one sent"
    )

    runs = _poll(
        lambda: [r["mapRunArn"] for page in sfn.get_paginator("list_map_runs").paginate(
            executionArn=exec_arn) for r in page["mapRuns"]],
        lambda arns: len(arns) == 2,
        budget_s=_budget(ctx, 60.0), what="ListMapRuns",
    )
    run_shape = (
        rf"arn:[^:]+:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:mapRun:"
        rf"{re.escape(machine_name)}/(bysize|bycount):[^:]+"
    )
    assert all(re.fullmatch(run_shape, arn) for arn in runs), (
        f"ListMapRuns returned mapRunArn values {runs!r}"
    )
    by_label = {re.fullmatch(run_shape, arn).group(1): arn for arn in runs}
    assert set(by_label) == {"bysize", "bycount"}, (
        f"the map runs are labelled {sorted(by_label)!r}, expected bysize and bycount"
    )
    for label, expected_children in (("bysize", len(size_batches)), ("bycount", 1)):
        described = _poll(
            lambda a=by_label[label]: sfn.describe_map_run(mapRunArn=a),
            lambda d, n=expected_children: d["status"] == "SUCCEEDED"
            and d["executionCounts"]["succeeded"] == n
            and d["itemCounts"]["succeeded"] == _ITEM_COUNT,
            budget_s=_budget(ctx, 90.0), what=f"the {label} map run counts",
        )
        assert described["executionCounts"]["total"] == expected_children, (
            f"the {label} map run counts {described['executionCounts']['total']!r} child runs, "
            f"expected one per batch ({expected_children})"
        )
        assert described["itemCounts"]["total"] == _ITEM_COUNT, (
            f"the {label} map run counts {described['itemCounts']['total']!r} items, "
            f"expected {_ITEM_COUNT}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
