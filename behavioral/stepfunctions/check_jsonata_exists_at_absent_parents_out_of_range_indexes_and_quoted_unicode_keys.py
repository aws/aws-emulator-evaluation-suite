"""jsonata-exists-at-absent-parents-out-of-range-indexes-and-quoted-unicode-keys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-exists-at-absent-parents-out-of-range-indexes-and-quoted-unicode-keys"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_IN = "$states.input"
_PROBES = {
    "absentParent": (f"{_IN}.shipment.address.city", False),
    "absentLeaf": (f"{_IN}.order.total", False),
    "mappedLeaf": (f"{_IN}.order.lines.sku", True),
    "mappedLeafAbsent": (f"{_IN}.order.lines.qty", False),
    "lastIndex": (f"{_IN}.scores[2]", True),
    "pastLastIndex": (f"{_IN}.scores[3]", False),
    "negativeIndex": (f"{_IN}.scores[-3]", True),
    "pastFirstNegative": (f"{_IN}.scores[-4]", False),
    "quotedUnicodeKey": (f"{_IN}.`größe ✓`", True),
    "quotedAsciiTwin": (f"{_IN}.`grosse ✓`", False),
    "contextName": ("$states.context.Execution.Name", True),
}

_DEFINITION = {
    "QueryLanguage": "JSONata",
    "StartAt": "Probe",
    "States": {
        "Probe": {
            "Type": "Pass",
            "Output": {k: "{% $exists(" + path + ") %}" for k, (path, _) in _PROBES.items()},
            "End": True,
        }
    },
}

_INPUT = {
    "order": {"lines": [{"sku": "A1"}, {"sku": "B2"}]},
    "scores": [0, 0, 0],
    "größe ✓": 0,
}


def _undo(fn, *gone_codes):
    """A cleanup callable: the named not-found codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _seconds(ctx, fallback: float) -> float:
    """How long a wait may run: what the runner leaves, at least 15 s."""
    left = ctx.time_left()
    return fallback if left is None else max(15.0, left - 10.0)


def _drop_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine; done once it is gone, or DELETING with nothing left running."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + _seconds(ctx, 90.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status} with {len(running)} running execution(s)")
        time.sleep(2)


def _machine(ctx, sfn, iam) -> str:
    """A STANDARD machine run by a fresh role that has no permissions of its own."""
    role = ctx.unique_name("sim2real-sfnexist-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-sfnexist-"), definition=json.dumps(_DEFINITION),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            # poll-interval: a new role becomes assumable with no readable signal
            time.sleep(min(2 ** attempt, 8))
            continue
        ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
        return arn
    raise AssertionError("unreachable")


def _execute(ctx, sfn, arn: str, payload: dict) -> dict:
    """Start one execution and read it until it leaves RUNNING."""
    run_arn = sfn.start_execution(stateMachineArn=arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$exists is false under an absent parent, past either end of an array and for a near-miss
    quoted key, and true at the last index, the lowest in-range negative index and a quoted
    unicode key.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    arn = _machine(ctx, sfn, iam)

    desc = _execute(ctx, sfn, arn, _INPUT)
    assert desc["status"] == "SUCCEEDED", (
        f"every $exists probe must evaluate; got {desc['status']!r} "
        f"error={desc.get('error')!r} cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    assert set(got) == set(_PROBES), f"output keys {sorted(got)!r}, expected {sorted(_PROBES)!r}"
    for key, (path, want) in _PROBES.items():
        assert got[key] is want, f"$exists({path}) gave {got[key]!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
