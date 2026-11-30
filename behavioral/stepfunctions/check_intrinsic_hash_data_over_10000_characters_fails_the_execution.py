"""intrinsic-hash-data-over-10000-characters-fails-the-execution."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intrinsic-hash-data-over-10000-characters-fails-the-execution"
GROUP = "intrinsic-functions"
SERVICES = ["stepfunctions"]

_SERVICE_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

_DIGEST_FLOW = json.dumps(
    {
        "StartAt": "Digest",
        "States": {
            "Digest": {
                "Type": "Pass",
                "Parameters": {"sum.$": "States.Hash($.payload, 'SHA-256')"},
                "End": True,
            }
        },
    }
)


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _quiet_if_gone(undo, *codes: str):
    """Cleanup step that swallows only the listed not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _remove_workflow(sfn, arn: str, ctx) -> None:
    """Delete the workflow and hold until it reads as deleting or absent."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    stop_at = time.monotonic() + max(10.0, min(60.0, _time_left(ctx) - 5))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > stop_at:
            raise AssertionError(f"workflow still {status!r} after DeleteStateMachine: {arn}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """States.Hash digests data of exactly 10,000 characters to the SHA-256 of its UTF-8 bytes,
    and data of 10,001 characters fails the execution with States.Runtime.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/intrinsic-functions.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role = ctx.unique_name("sim2real-sfn-hashcap-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_SERVICE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_gone(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    workflow = ctx.unique_name("sim2real-hashcap-")
    arn = None
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=workflow,
                definition=_DIGEST_FLOW,
                roleArn=role_arn,
                type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # IAM has not yet propagated the trust policy of the role made just above.
            retry = exc.response["Error"]["Code"] == "AccessDeniedException"
            if not retry or attempt == 9 or _time_left(ctx) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda a=arn: _remove_workflow(sfn, a, ctx))

    # Two-byte characters, so a byte count would put the limit somewhere else.
    at_limit = "é" * 10_000
    answer = sfn.start_sync_execution(stateMachineArn=arn, input=json.dumps({"payload": at_limit}))
    assert answer["status"] == "SUCCEEDED", (
        f"hashing 10,000 characters ended {answer['status']!r}: {answer.get('cause')!r}"
    )
    digest = hashlib.sha256(at_limit.encode("utf-8")).hexdigest()
    assert json.loads(answer["output"]) == {"sum": digest}, (
        f"10,000-character digest was {answer['output']!r}, expected {digest!r}"
    )

    answer = sfn.start_sync_execution(
        stateMachineArn=arn, input=json.dumps({"payload": at_limit + "é"})
    )
    outcome = (answer["status"], answer.get("error"))
    assert outcome == ("FAILED", "States.Runtime"), (
        f"hashing 10,001 characters ended {outcome!r}, expected a States.Runtime failure"
    )
    # The cause is free text; it is held only to naming the intrinsic that refused the data.
    assert "States.Hash($.payload, 'SHA-256')" in answer.get("cause", ""), (
        f"the 10,001-character failure cause names another source: {answer.get('cause')!r}"
    )
    assert "output" not in answer, f"a failed hash still returned output {answer.get('output')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
