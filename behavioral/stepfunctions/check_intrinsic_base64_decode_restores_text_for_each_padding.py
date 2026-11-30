"""intrinsic-base64-decode-restores-text-for-each-padding."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-base64-decode-restores-text-for-each-padding"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _budget(ctx, reserve_s, cap_s, floor_s) -> float:
    """Seconds a wait may take: what the runner leaves less ``reserve_s``, within its floor and cap."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _drop_machine(ctx, sfn, arn) -> None:
    """Delete the machine, then wait until it reads as deleting or gone with nothing running.

    Every execution here was polled to a terminal status, so once the delete is accepted no
    execution assumes the role and the role's own teardown may follow.
    """
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _budget(ctx, 5.0, 60.0, 10.0)
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
            running = sfn.list_executions(
                stateMachineArn=arn, statusFilter="RUNNING", maxResults=1,
            )["executions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"state machine reads {status!r} with {len(running)} running execution(s) "
                "after its delete"
            )
        time.sleep(2)


def _pass_machine(ctx, parameters) -> str:
    """A STANDARD machine of one Pass state whose Parameters hold ``parameters``."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-sfn-intr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    definition = json.dumps({
        "StartAt": "Eval",
        "States": {"Eval": {"Type": "Pass", "Parameters": parameters, "End": True}},
    })
    name = ctx.unique_name("sim2real-sfn-intr-")
    # A role IAM just created can be refused as not assumable until it propagates.
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda a=arn: _drop_machine(ctx, sfn, a))
    return arn


def _execute(ctx, machine_arn, document) -> dict:
    """Start one execution with ``document`` as input and poll it to a terminal status."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, input=json.dumps(document),
    )["executionArn"]
    deadline = time.monotonic() + _budget(ctx, 30.0, 90.0, 15.0)
    while True:
        seen = sfn.describe_execution(executionArn=exec_arn)
        if seen["status"] in _TERMINAL:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {seen['status']!r} at its deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """States.Base64Decode turns an encoded input back into its text for two, one and no padding
    characters and for multi-byte UTF-8.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    texts = {"twoPads": "pear", "onePad": "lemon", "noPad": "fig", "utf8": "Grüße aus Köln"}
    encoded = {k: base64.b64encode(v.encode("utf-8")).decode("ascii") for k, v in texts.items()}
    machine = _pass_machine(ctx, {f"{k}.$": f"States.Base64Decode($.{k})" for k in texts})
    done = _execute(ctx, machine, encoded)
    assert done["status"] == "SUCCEEDED", (
        f"decoding must succeed, got {done['status']!r} "
        f"error={done.get('error')!r} cause={done.get('cause')!r}"
    )
    out = json.loads(done["output"])
    for key, text in texts.items():
        assert out.get(key) == text, (
            f"Base64Decode({encoded[key]!r}) must be {text!r}, got {out.get(key)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
