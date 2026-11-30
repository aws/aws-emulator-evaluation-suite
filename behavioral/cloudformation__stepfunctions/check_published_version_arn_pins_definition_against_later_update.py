"""published-version-arn-pins-definition-against-later-update."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "published-version-arn-pins-definition-against-later-update"
GROUP = "state-machine"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A published version ARN keeps serving the definition it was cut from, with a stable
    revisionId, after the unqualified ARN has moved on twice.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    name = ctx.unique_name("sim2real-scn-sfn-")

    created = _create(ctx, name=name, role_arn=role_arn, definition=_ASL_V1)
    arn = created["stateMachineArn"]

    first = sfn.update_state_machine(stateMachineArn=arn, definition=_ASL_V2, publish=True)
    v1_arn = first.get("stateMachineVersionArn")
    assert v1_arn == f"{arn}:1", (
        f"the first publish returned version ARN {v1_arn!r}, expected the unqualified ARN with ':1'"
    )

    # ListStateMachineVersions can still be empty right after a publish, so poll the version ARN.
    v1 = _poll(
        lambda: _describe_or_none(ctx, v1_arn),
        lambda d: d is not None,
        description=f"version {v1_arn} is describable",
    )
    assert v1["definition"] == _ASL_V2, (
        f"version 1 serves {v1['definition']!r}, but it was cut from the V2 definition"
    )
    assert v1.get("revisionId"), (
        f"a published version reports no revisionId: {sorted(v1)!r} — a frozen version is a named "
        f"revision, so the field cannot be absent here the way it is on an unrevised machine"
    )

    second = sfn.update_state_machine(stateMachineArn=arn, definition=_ASL_V3, publish=True)
    v2_arn = second.get("stateMachineVersionArn")
    assert v2_arn == f"{arn}:2", (
        f"the second publish returned version ARN {v2_arn!r}, expected the unqualified ARN with ':2'"
    )

    live = _poll(
        lambda: sfn.describe_state_machine(stateMachineArn=arn),
        lambda d: d["definition"] == _ASL_V3,
        description="the unqualified ARN serves the newest definition",
    )
    assert live["definition"] == _ASL_V3, f"the live ARN serves {live['definition']!r}, expected V3"

    v1_again = sfn.describe_state_machine(stateMachineArn=v1_arn)
    assert v1_again["definition"] == _ASL_V2, (
        f"version 1 now serves {v1_again['definition']!r}; a published version is immutable and must "
        f"still serve the V2 bytes after two later updates"
    )
    assert v1_again["revisionId"] == v1["revisionId"], (
        f"version 1's revisionId moved from {v1['revisionId']!r} to {v1_again['revisionId']!r}"
    )
    assert json.loads(v1_again["definition"])["Comment"] != json.loads(live["definition"])["Comment"], (
        f"the version and the live ARN agree on Comment "
        f"{json.loads(live['definition'])['Comment']!r} — the two ARNs are serving one record"
    )


def _asl(comment: str) -> str:
    return json.dumps(
        {
            "Comment": comment,
            "StartAt": "Normalize",
            "States": {
                "Normalize": {
                    "Type": "Pass",
                    "Parameters": {"taskId.$": "$.taskId", "status": "NORMALIZED"},
                    "ResultPath": "$.detail",
                    "Next": "TaskSucceeded",
                },
                "TaskSucceeded": {"Type": "Succeed"},
            },
        }
    )


_ASL_V1 = _asl("orchestration v1")
_ASL_V2 = _asl("orchestration v2")
_ASL_V3 = _asl("orchestration v3")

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


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _describe_or_none(ctx, arn: str):
    from botocore.exceptions import ClientError

    try:
        return ctx.client("stepfunctions").describe_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
            return None
        raise


def _sfn_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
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
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=arn))
    return resp


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
