"""jsonata-partition-chunks-drive-map-iterations."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-partition-chunks-drive-map-iterations"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _owned_machine(ctx, definition):
    """A STANDARD state machine and the role it runs as, both removed at the end."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-partmap-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_STATES),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-partmap-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by the service yet.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _stop_if_running(sfn, exec_arn):
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _execute(ctx, machine_arn, payload):
    """Start one execution and read DescribeExecution until it reaches a terminal status."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=exec_arn: _stop_if_running(sfn, e), "ExecutionDoesNotExist"))
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 30)))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} when the wait ran out")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$partition splits seven records into chunks of three, and a Map state over its result runs
    one iteration per chunk, each seeing its chunk in order with a short last one.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    records = [{"sku": f"part-{n}", "qty": n} for n in range(1, 8)]
    size = 3
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Split",
        "States": {
            "Split": {
                "Type": "Pass",
                "Output": {"batches": "{% $partition($states.input.records, $states.input.size) %}"},
                "Next": "EachBatch",
            },
            "EachBatch": {
                "Type": "Map",
                "Items": "{% $states.input.batches %}",
                "MaxConcurrency": 1,
                "ItemProcessor": {
                    "ProcessorConfig": {"Mode": "INLINE"},
                    "StartAt": "Summarise",
                    "States": {"Summarise": {
                        "Type": "Pass",
                        "Output": {
                            "count": "{% $count($states.input) %}",
                            "skus": "{% [$states.input.sku] %}",
                            "qty": "{% $sum($states.input.qty) %}",
                        },
                        "End": True,
                    }},
                },
                "End": True,
            },
        },
    }
    machine = _owned_machine(ctx, definition)
    desc = _execute(ctx, machine, {"records": records, "size": size})
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )

    chunks = [records[i:i + size] for i in range(0, len(records), size)]
    want = [{"count": len(c), "skus": [r["sku"] for r in c], "qty": sum(r["qty"] for r in c)}
            for c in chunks]
    got = json.loads(desc["output"])
    assert got == want, f"the Map over $partition's chunks returned {got!r}, expected {want!r}"

    sfn = ctx.client("stepfunctions")
    events = [e for page in sfn.get_paginator("get_execution_history").paginate(
        executionArn=desc["executionArn"]) for e in page["events"]]
    started = [e for e in events if e["type"] == "MapStateStarted"]
    assert len(started) == 1, f"expected one MapStateStarted event, history had {len(started)}"
    length = started[0]["mapStateStartedEventDetails"]["length"]
    assert length == len(chunks), (
        f"the Map state was handed {length!r} items; $partition of {len(records)} records "
        f"by {size} makes {len(chunks)} chunks"
    )
    done = [e for e in events if e["type"] == "MapIterationSucceeded"]
    assert len(done) == len(chunks), (
        f"{len(done)} Map iterations succeeded, expected one per chunk ({len(chunks)})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
