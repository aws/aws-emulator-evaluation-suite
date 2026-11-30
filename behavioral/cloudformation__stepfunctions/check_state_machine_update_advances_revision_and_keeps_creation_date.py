"""state-machine-update-advances-revision-and-keeps-creation-date."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "state-machine-update-advances-revision-and-keeps-creation-date"
GROUP = "state-machine"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateStateMachine replaces the definition, mints a revisionId that did not exist before, and
    leaves creationDate untouched: the same ARN now serves different bytes, but it still dates to its
    CREATE rather than to the most recent write.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    name = ctx.unique_name("sim2real-scn-sfn-")

    created = _create(ctx, name=name, role_arn=role_arn, definition=_ASL_V1)
    arn = created["stateMachineArn"]
    before = sfn.describe_state_machine(stateMachineArn=arn)
    assert "revisionId" not in before, (
        f"an unrevised state machine already reports revisionId {before.get('revisionId')!r}; the "
        f"key must not exist until the first update"
    )

    updated = sfn.update_state_machine(stateMachineArn=arn, definition=_ASL_V2)
    assert updated.get("revisionId"), (
        f"UpdateStateMachine returned no revisionId: {sorted(updated)!r}"
    )
    assert "stateMachineVersionArn" not in updated, (
        f"UpdateStateMachine minted a version ARN {updated.get('stateMachineVersionArn')!r} without "
        f"publish=True — publishing is opt-in and an implicit version changes the alias surface"
    )

    after = _poll(
        lambda: sfn.describe_state_machine(stateMachineArn=arn),
        lambda d: d["definition"] == _ASL_V2,
        description="the update is visible to DescribeStateMachine",
    )
    assert after["definition"] == _ASL_V2, (
        f"describe still serves {after['definition']!r} after the update"
    )
    assert after.get("revisionId") == updated["revisionId"], (
        f"describe reports revisionId {after.get('revisionId')!r}, the update returned "
        f"{updated['revisionId']!r} — the two must name the same revision"
    )
    assert after["creationDate"] == before["creationDate"], (
        f"creationDate moved from {before['creationDate']!r} to {after['creationDate']!r} across an "
        f"update; an update is not a create"
    )
    assert after["name"] == name, (
        f"the update changed the name to {after['name']!r}; UpdateStateMachine cannot rename"
    )


def _asl(comment: str, fail_cause: str) -> str:
    return json.dumps(
        {
            "Comment": comment,
            "StartAt": "Normalize",
            "States": {
                "Normalize": {
                    "Type": "Pass",
                    "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
                    "ResultPath": "$.detail",
                    "Next": "CheckResult",
                },
                "CheckResult": {
                    "Type": "Choice",
                    "Choices": [
                        {"Variable": "$.taskId", "StringEquals": "ok", "Next": "TaskSucceeded"}
                    ],
                    "Default": "TaskFailed",
                },
                "TaskSucceeded": {"Type": "Succeed"},
                "TaskFailed": {
                    "Type": "Fail",
                    "Error": "TaskProcessingFailed",
                    "Cause": fail_cause,
                },
            },
        }
    )


_ASL_V1 = _asl("reconciliation task orchestration", "task processing did not complete successfully")
_ASL_V2 = _asl("reconciliation task orchestration, revised", "reconciliation could not be completed")

_TRUST = json.dumps(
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

_ROLE_PROPAGATION_WAIT_S = 90.0


def _teardown(undo, *not_found: str):
    """Run `undo()`; only the resource's own not-found codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD") -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs (no pollable condition)."""
    from botocore.exceptions import ClientError

    sfn = ctx.client("stepfunctions")
    kwargs = {"name": name, "definition": definition, "roleArn": role_arn,
              "tags": [{"key": "sim2real:managed", "value": "true"}]}
    if sm_type != "STANDARD":
        kwargs["type"] = sm_type
    deadline = time.monotonic() + _ROLE_PROPAGATION_WAIT_S
    last = None
    while True:
        try:
            resp = sfn.create_state_machine(**kwargs)
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateStateMachine still AccessDenied after {_ROLE_PROPAGATION_WAIT_S}s of "
                    f"role propagation: {last}"
                ) from exc
            time.sleep(3)
    arn = resp["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn)))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
