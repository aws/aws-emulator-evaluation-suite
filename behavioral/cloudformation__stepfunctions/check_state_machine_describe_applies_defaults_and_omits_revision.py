"""state-machine-describe-applies-defaults-and-omits-revision."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "state-machine-describe-applies-defaults-and-omits-revision"
GROUP = "state-machine"
SERVICES = ["cloudformation", "stepfunctions"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A state machine created with only the four required inputs comes back with the documented
    defaults filled in — type, logging, tracing, encryption — and with revisionId, label,
    description and variableReferences still absent until something revises or references one.
    """
    sfn = ctx.client("stepfunctions")
    role_arn = _sfn_role(ctx)
    name = ctx.unique_name("sim2real-scn-sfn-")

    created = _create(ctx, name=name, role_arn=role_arn, definition=_ASL)

    desc = sfn.describe_state_machine(stateMachineArn=created["stateMachineArn"])

    # declared values survive, byte for byte
    assert desc["name"] == name, f"describe returned name {desc['name']!r}, created {name!r}"
    assert desc["definition"] == _ASL, (
        f"the definition did not round-trip: describe returned {desc['definition']!r}"
    )
    assert desc["roleArn"] == role_arn, (
        f"describe returned roleArn {desc['roleArn']!r}, created with {role_arn!r}"
    )
    assert desc["stateMachineArn"] == created["stateMachineArn"], (
        f"describe returned arn {desc['stateMachineArn']!r}, create returned "
        f"{created['stateMachineArn']!r}"
    )

    # the single terminal state, and the ONLY one CreateStateMachine leads to
    assert desc["status"] == "ACTIVE", f"status is {desc['status']!r}, expected 'ACTIVE'"

    # defaults are APPLIED, not absent and not null
    assert desc["type"] == "STANDARD", (
        f"type defaulted to {desc['type']!r}; StateMachineType was omitted so it must be 'STANDARD'"
    )
    assert desc["loggingConfiguration"] == {"level": "OFF", "includeExecutionData": False}, (
        f"loggingConfiguration defaulted to {desc['loggingConfiguration']!r}, expected "
        f"level OFF with includeExecutionData False"
    )
    assert desc["tracingConfiguration"] == {"enabled": False}, (
        f"tracingConfiguration defaulted to {desc['tracingConfiguration']!r}, expected enabled False"
    )
    assert desc["encryptionConfiguration"] == {"type": "AWS_OWNED_KEY"}, (
        f"encryptionConfiguration defaulted to {desc['encryptionConfiguration']!r}, expected "
        f"type AWS_OWNED_KEY"
    )

    # nested structure survives as structure, not as a flattened blob
    states = json.loads(desc["definition"])["States"]
    assert isinstance(states["CheckResult"]["Choices"], list), (
        f"the Choice state's Choices came back as {type(states['CheckResult']['Choices']).__name__}, "
        f"expected a list of maps"
    )
    assert states["CheckResult"]["Choices"][0]["Next"] == "TaskSucceeded", (
        f"the first Choice rule reads {states['CheckResult']['Choices'][0]!r}; its Next must survive"
    )

    # an omission stays an omission: nothing has revised this machine yet, and no state in the
    # definition references a variable, so the per-state variableReferences map stays unshown too
    absent = sorted(
        k for k in ("revisionId", "label", "description", "variableReferences") if k in desc
    )
    assert absent == [], (
        f"DescribeStateMachine supplied {absent!r} on an unrevised, unpublished, undescribed state "
        f"machine with no variable references — those keys appear only once the corresponding "
        f"thing exists, and an emulator that always returns them changes what a caller can "
        f"conclude from their absence"
    )


_ASL = json.dumps(
    {
        "Comment": "reconciliation task orchestration",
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
                "Cause": "task processing did not complete successfully",
            },
        },
    }
)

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


def _sfn_role(ctx) -> str:
    """A states.amazonaws.com role, cleaned up after the machines that reference it (LIFO)."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-sfnrole-")
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _create(ctx, *, name: str, role_arn: str, definition: str, sm_type: str = "STANDARD") -> dict:
    """CreateStateMachine with the bounded retry a fresh IAM role needs.

    IAM exposes no condition that says a role has become assumable, so the retry at FIRST USE of the
    permission is what makes this correct; there is no create-side wait to poll instead. `type` is
    passed only when the caller asks for a non-default one, so the default-applied assertion above
    stays about an omitted field.
    """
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
