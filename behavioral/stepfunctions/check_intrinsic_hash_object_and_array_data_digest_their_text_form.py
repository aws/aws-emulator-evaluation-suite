"""intrinsic-hash-object-and-array-data-digest-their-text-form."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-object-and-array-data-digest-their-text-form"
GROUP = "intrinsics"
SERVICES = ["stepfunctions"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remaining(ctx, cap_s: float) -> float:
    """Seconds to spend on one wait: at most ``cap_s`` and inside the check's own budget."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 20.0))


def _role(ctx) -> str:
    """A role Step Functions may assume; Pass states need no permissions on it."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-hashtext-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST, Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _retire_machine(ctx, sfn, arn: str) -> None:
    """Delete the machine and read it until it is gone or DELETING, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    end = time.monotonic() + _remaining(ctx, 120.0)
    while True:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("the state machine was still ACTIVE after its delete")
        time.sleep(2)


def _machine(ctx, sfn, role_arn: str) -> str:
    definition = {
        "StartAt": "Digest",
        "States": {
            "Digest": {
                "Type": "Pass",
                "Parameters": {
                    "md5.$": "States.Hash($.subject, 'MD5')",
                    "sha256.$": "States.Hash($.subject, 'SHA-256')",
                },
                "Next": "Done",
            },
            "Done": {"Type": "Pass", "End": True},
        },
    }
    name = ctx.unique_name("sim2real-sfn-hashtext-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before the service may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _retire_machine(ctx, sfn, a))
    return arn


def _stop_if_running(sfn, arn: str) -> None:
    if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=arn)


def _run_to_end(ctx, sfn, machine_arn: str, payload: dict) -> dict:
    """Start one execution with ``payload`` and read it until it leaves RUNNING."""
    arn = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
    end = time.monotonic() + _remaining(ctx, 90.0)
    while True:
        described = sfn.describe_execution(executionArn=arn)
        if described["status"] != "RUNNING":
            return described
        if time.monotonic() > end:
            raise AssertionError(f"execution for {payload!r} never left RUNNING")
        time.sleep(1)


def _digests(text: str) -> dict:
    raw = text.encode("utf-8")
    return {"md5": hashlib.md5(raw).hexdigest(), "sha256": hashlib.sha256(raw).hexdigest()}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """States.Hash takes an object or an array as its data argument and digests a text form: an
    object as {key=value}, not its JSON text, and an array as its compact JSON text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _machine(ctx, sfn, _role(ctx))

    cases = (
        ("Q3 ledger", "Q3 ledger"),
        ({"ledger": "Q3"}, "{ledger=Q3}"),
        (["Q3", "ledger"], '["Q3","ledger"]'),
    )
    for subject, text in cases:
        done = _run_to_end(ctx, sfn, machine_arn, {"subject": subject})
        assert done["status"] == "SUCCEEDED", (
            f"hashing {subject!r} should succeed, got {done['status']!r} "
            f"error={done.get('error')!r} cause={done.get('cause')!r}"
        )
        got = json.loads(done["output"])
        want = _digests(text)
        assert got == want, (
            f"{subject!r} should be digested as the text {text!r} to {want!r}, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
