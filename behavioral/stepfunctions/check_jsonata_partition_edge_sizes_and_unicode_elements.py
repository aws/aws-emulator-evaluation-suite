"""jsonata-partition-edge-sizes-and-unicode-elements."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-partition-edge-sizes-and-unicode-elements"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_STATES_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_FINISHED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _teardown(undo, *not_found):
    """Run ``undo()`` and raise on any failure but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _machine_with_role(ctx, definition):
    """Create the execution role and the STANDARD machine; both are deleted in cleanup."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-partedge-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_STATES_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    machine_name = ctx.unique_name("sim2real-partedge-")
    attempt = 0
    while True:
        try:
            machine_arn = sfn.create_state_machine(
                name=machine_name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            attempt += 1
            # IAM has not yet made the new role assumable by states.amazonaws.com.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt >= 10:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=machine_arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return machine_arn


def _halt(sfn, exec_arn):
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _run_to_end(ctx, machine_arn, payload):
    """StartExecution, then DescribeExecution until the status is terminal."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("edge-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=exec_arn: _halt(sfn, e), "ExecutionDoesNotExist"))
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 30))
    deadline = time.monotonic() + budget
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _FINISHED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution was still {desc['status']!r} after {budget:.0f}s")
        time.sleep(1)


def _chunk(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$partition at its edges: a chunk size of one, larger than the array, an exact divisor and a
    fractional size rounded down keep unicode strings intact; an empty array yields undefined.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    words = ["é", "日本語", "✓", "naïve", "😀"]
    cases = {
        "one_each": (words[:3], 1),
        "bigger_than_array": (words[:2], 10),
        "exact_divisor": (words[:4], 2),
        "fraction_floors": (words, 2.9),
        "one_element": (["solo"], 1),
    }
    payload = {k: {"items": items, "size": size} for k, (items, size) in cases.items()}
    payload["empty"] = {"items": [], "size": 3}
    output = {k: f"{{% $partition($states.input.{k}.items, $states.input.{k}.size) %}}"
              for k in cases}
    # An empty array partitions to nothing, which a field cannot hold, so test its existence.
    output["empty_exists"] = (
        "{% $exists($partition($states.input.empty.items, $states.input.empty.size)) %}"
    )
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Chunk",
        "States": {"Chunk": {"Type": "Pass", "Output": output, "End": True}},
    }
    desc = _run_to_end(ctx, _machine_with_role(ctx, definition), payload)
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    for key, (items, size) in cases.items():
        want = _chunk(items, int(size))
        assert got.get(key) == want, (
            f"$partition({items!r}, {size!r}) gave {got.get(key)!r}, expected {want!r}"
        )
    assert got.get("empty_exists") is False, (
        f"$exists($partition([], 3)) gave {got.get('empty_exists')!r}, expected false"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
