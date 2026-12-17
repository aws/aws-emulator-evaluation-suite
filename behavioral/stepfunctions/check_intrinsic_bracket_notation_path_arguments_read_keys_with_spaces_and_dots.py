"""intrinsic-bracket-notation-path-arguments-read-keys-with-spaces-and-dots."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-bracket-notation-path-arguments-read-keys-with-spaces-and-dots"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_DEFINITION = {
    "StartAt": "Lookup",
    "States": {
        "Lookup": {
            "Type": "Pass",
            "Parameters": {
                "stocked.$": "States.ArrayContains($['in stock'], $['wanted item'])",
                "distinct.$": "States.ArrayUnique($['in stock'])",
                "total.$": "States.MathAdd($['unit price'], $['qty.ordered'])",
                "label.$": "States.Base64Encode($.shelf['bin label'])",
            },
            "End": True,
        }
    },
}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
def _within(ctx, cap_s: float) -> float:
    """``cap_s``, shortened so a wait ends before the runner's own budget does."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-sfn-brkt-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    return arn


def _gone(ctx, sfn, arn: str, cap_s: float) -> None:
    """Delete the machine and wait until a describe no longer finds it, so its role outlives it."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop = time.monotonic() + _within(ctx, cap_s)
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("state machine still described after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-sfn-brkt-")
    for attempt in range(7):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(_DEFINITION), roleArn=role_arn,
                type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # The new role's trust policy takes a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 6:
                raise
            time.sleep(1.5 * (attempt + 1))
    # Held: if the machine is still deleting, its role must stay.
    ctx.on_cleanup(lambda m=arn: _gone(ctx, sfn, m, 50.0), holds_earlier=True)
    return arn




def _execute(ctx, sfn, machine: str, payload: dict) -> dict:
    run_arn = sfn.start_execution(
        stateMachineArn=machine, name=ctx.unique_name("run-"), input=json.dumps(payload)
    )["executionArn"]
    stop = time.monotonic() + _within(ctx, 90.0)
    while True:
        desc = sfn.describe_execution(executionArn=run_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > stop:
            raise AssertionError(f"execution with input {payload!r} never left RUNNING")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Intrinsic path arguments in square-bracket notation read keys holding spaces or a dot as one
    literal key name, never as a nested path, for ArrayContains, ArrayUnique, MathAdd and Base64Encode.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx, ctx.client("iam")))

    stock = ["bolt", "nut", "washer", "nut", "bolt"]
    payload = {
        "in stock": stock,
        "wanted item": "washer",
        "unit price": 17,
        "qty.ordered": 25,
        # A nested decoy: reading 'qty.ordered' as a path would add 900 instead of 25.
        "qty": {"ordered": 900},
        "shelf": {"bin label": "aisle 4 / bin 9"},
    }
    desc = _execute(ctx, sfn, machine, payload)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    assert out["stocked"] is True, f"ArrayContains over bracketed keys gave {out['stocked']!r}, want True"
    assert sorted(out["distinct"]) == sorted(set(stock)) and len(out["distinct"]) == len(set(stock)), (
        f"ArrayUnique($['in stock']) gave {out['distinct']!r}, want each of {sorted(set(stock))!r} once"
    )
    assert out["total"] == 17 + 25, (
        f"MathAdd($['unit price'], $['qty.ordered']) gave {out['total']!r}, want {17 + 25}"
    )
    want = base64.b64encode(payload["shelf"]["bin label"].encode("utf-8")).decode("ascii")
    assert out["label"] == want, f"Base64Encode($.shelf['bin label']) gave {out['label']!r}, want {want!r}"

    absent = _execute(ctx, sfn, machine, {**payload, "wanted item": "rivet"})
    assert absent["status"] == "SUCCEEDED", (
        f"second execution ended {absent['status']!r}: {absent.get('error')!r} {absent.get('cause')!r}"
    )
    assert json.loads(absent["output"])["stocked"] is False, (
        f"ArrayContains for an item not stocked gave {json.loads(absent['output'])['stocked']!r}, want False"
    )

    # A STANDARD machine finishes deleting in the background; wait here, where the budget allows.
    _gone(ctx, sfn, machine, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
