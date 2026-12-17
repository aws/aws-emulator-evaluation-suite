"""parallel-result-selector-intrinsics-read-branch-outputs-as-root."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-result-selector-intrinsics-read-branch-outputs-as-root"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_SLOTS = ("w", "x", "y", "z")
_DEFINITION = {
    "StartAt": "Fan",
    "States": {
        "Fan": {
            "Type": "Parallel",
            "Branches": [
                {"StartAt": f"Pick{s}", "States": {f"Pick{s}": {"Type": "Pass", "OutputPath": f"$.{s}", "End": True}}}
                for s in _SLOTS
            ],
            "ResultSelector": {
                "distinct.$": "States.ArrayUnique($)",
                "count.$": "States.ArrayLength($)",
                "hasProbe.$": "States.ArrayContains($, $[0])",
                "hasSpare.$": "States.ArrayContains($, $$.Execution.Input.spare)",
                "firstEncoded.$": "States.Base64Encode(States.ArrayGetItem($, 0))",
            },
            "ResultPath": "$.summary",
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
    name = ctx.unique_name("sim2real-sfn-prs-")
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
    name = ctx.unique_name("sim2real-sfn-prs-")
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
    """In a Parallel state's ResultSelector, $ is the array of branch outputs in branch order, so
    ArrayUnique, ArrayLength, ArrayContains and Base64Encode act on those outputs, not on the input:
    an input value no branch outputs is not contained, and is once a branch outputs it.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/state-parallel.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _machine(ctx, sfn, _role(ctx, ctx.client("iam")))

    picks = {"w": "amber", "x": "teal", "y": "amber", "z": "plum"}
    desc = _execute(ctx, sfn, machine, {**picks, "spare": "coral"})
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    out = json.loads(desc["output"])
    branch_outputs = [picks[s] for s in _SLOTS]
    assert {k: out[k] for k in _SLOTS} == picks, f"ResultPath must keep the input beside summary: {out!r}"
    summary = out["summary"]
    assert set(summary) == {"distinct", "count", "hasProbe", "hasSpare", "firstEncoded"}, (
        f"ResultSelector should emit exactly its five keys, got {sorted(summary)!r}"
    )
    assert summary["count"] == len(branch_outputs), (
        f"ArrayLength($) gave {summary['count']!r}, want {len(branch_outputs)} branch outputs"
    )
    assert sorted(summary["distinct"]) == sorted(set(branch_outputs)), (
        f"ArrayUnique($) gave {summary['distinct']!r}, want each of {sorted(set(branch_outputs))!r} once"
    )
    assert len(summary["distinct"]) == len(set(branch_outputs)), (
        f"ArrayUnique($) kept a duplicate: {summary['distinct']!r}"
    )
    assert summary["hasProbe"] is True, f"ArrayContains($, $[0]) gave {summary['hasProbe']!r}, want True"
    assert summary["hasSpare"] is False, (
        f"ArrayContains($, 'coral') gave {summary['hasSpare']!r}, want False: 'coral' is in the input "
        f"but no branch outputs it"
    )
    want = base64.b64encode(branch_outputs[0].encode("utf-8")).decode("ascii")
    assert summary["firstEncoded"] == want, (
        f"Base64Encode of the first branch output gave {summary['firstEncoded']!r}, "
        f"want {want!r} for {branch_outputs[0]!r}"
    )

    # Every branch the same value: the result keeps four entries and collapses to one distinct.
    same = _execute(ctx, sfn, machine, {**{s: "plum" for s in _SLOTS}, "spare": "plum"})
    assert same["status"] == "SUCCEEDED", (
        f"second execution ended {same['status']!r}: {same.get('error')!r} {same.get('cause')!r}"
    )
    again = json.loads(same["output"])["summary"]
    assert (again["distinct"], again["count"]) == (["plum"], 4), (
        f"four identical branch outputs gave distinct {again['distinct']!r} and count {again['count']!r}"
    )
    assert again["hasSpare"] is True, (
        f"ArrayContains($, 'plum') gave {again['hasSpare']!r}, want True: every branch outputs 'plum'"
    )

    # A STANDARD machine finishes deleting in the background; wait here, where the budget allows.
    _gone(ctx, sfn, machine, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
