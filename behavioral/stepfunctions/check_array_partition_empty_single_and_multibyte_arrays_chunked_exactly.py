"""array-partition-empty-single-and-multibyte-arrays-chunked-exactly."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "array-partition-empty-single-and-multibyte-arrays-chunked-exactly"
GROUP = "intrinsic_functions"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# Each field partitions one input array; together they cover the empty, single-item,
# multi-byte, exact-fit and ragged-tail cases.
_CASES = {
    "empty": ("$.none", 3),
    "single": ("$.one", 1),
    "single_wide": ("$.one", 4),
    "exact_fit": ("$.glyphs", 4),
    "ragged": ("$.glyphs", 3),
    "per_item": ("$.glyphs", 1),
}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return call


def _retire_machine(sfn, arn, budget_s):
    """Delete the machine and poll until DescribeStateMachine no longer finds it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still deleting {budget_s:.0f}s after the delete")
        time.sleep(2.0)


def _drop_role_once_machines_gone(iam, sfn, role_name, machines):
    """Delete the role only after every machine made with it is gone; otherwise keep it and raise."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("a state machine made with the role is still deleting; role kept")
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _make_machine(ctx, sfn, role_arn, definition, machines):
    """CreateStateMachine, retrying only while the new role's trust is not yet visible."""
    name = ctx.unique_name("sim2real-partedge-")
    last = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc
            # IAM exposes no readiness signal for a new trust policy; back off from 1 s.
            time.sleep(min(2.0 ** attempt, 8.0))
            continue
        machines.append(arn)
        ctx.on_cleanup(lambda a=arn: _retire_machine(sfn, a, 40.0))
        return arn
    raise AssertionError(f"CreateStateMachine never accepted the new role: {last!r}")


def _stop_unless_done(sfn, arn):
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn, error="cleanup")


def _execute(ctx, sfn, machine_arn, payload):
    """StartExecution, then poll DescribeExecution until the run is no longer RUNNING."""
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_guarded(lambda a=exec_arn: _stop_unless_done(sfn, a), "ExecutionDoesNotExist"))
    deadline = time.monotonic() + max(15.0, min(120.0, _time_left(ctx) / 3))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING at its deadline: {desc['status']!r}")
        time.sleep(1.0)


def _chunks(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.ArrayPartition yields [] for an empty array, one chunk for one item, keeps multi-byte
    strings intact and in order, and leaves only the last chunk short.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    params = {f"{k}.$": f"States.ArrayPartition({ref}, {size})"
              for k, (ref, size) in _CASES.items()}
    definition = {"StartAt": "Split", "States": {
        "Split": {"Type": "Pass", "Parameters": params, "End": True}}}

    role_name = ctx.unique_name("sim2real-partedge-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    machines: list = []
    ctx.on_cleanup(lambda: _drop_role_once_machines_gone(iam, sfn, role_name, machines))
    machine_arn = _make_machine(ctx, sfn, role_arn, definition, machines)

    payload = {"none": [], "one": ["ñ"],
               "glyphs": ["Ä", "日本語", "🚀", "e\u0301", "Ω", "", "ß", "😀👍"]}
    done = _execute(ctx, sfn, machine_arn, payload)
    assert done["status"] == "SUCCEEDED", (
        f"every partition is valid, so the run must succeed; got {done['status']!r} "
        f"{done.get('error')!r} {done.get('cause')!r}"
    )
    out = json.loads(done["output"])

    want = {k: _chunks(payload[ref[2:]], size) for k, (ref, size) in _CASES.items()}
    assert set(out) == set(want), f"expected fields {sorted(want)!r}, got {sorted(out)!r}"
    for field, chunks in want.items():
        assert out[field] == chunks, (
            f"{params[field + '.$']} must give {chunks!r}, got {out[field]!r}"
        )

    # A deleted machine stays DELETING for minutes; wait it out so the role outlives it.
    _retire_machine(sfn, machine_arn, max(30.0, _time_left(ctx) - 45.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
