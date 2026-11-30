"""refarch-sfn-describe-state-machine-defaults-and-absent-revision-id."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "refarch-sfn-describe-state-machine-defaults-and-absent-revision-id"
GROUP = "job-poller-topology"
SERVICES = ["stepfunctions"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeStateMachine on a minimally created machine returns the logging/tracing/encryption
    defaults as maps and omits revisionId, description and label; a definition-changing update then
    makes revisionId appear.
    """
    sfn = ctx.client("stepfunctions")
    account = ctx.client("sts").get_caller_identity()["Account"]
    check_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{ctx.unique_name('sim2real-check-')}"

    role_arn = _create_role(
        ctx, "states.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}],
    )
    definition = {
        "StartAt": "CheckStatus",
        "States": {
            "CheckStatus": {
                "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
                "OutputPath": "$.Payload",
                "Parameters": {"FunctionName": check_arn, "Payload.$": "$"},
                "End": True,
            },
        },
    }
    name = ctx.unique_name("sim2real-poller-")
    sm_arn = sfn.create_state_machine(
        name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
    )["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn))

    desc = sfn.describe_state_machine(stateMachineArn=sm_arn)

    # Declared values survive.
    assert desc["name"] == name, f"name round-tripped as {desc['name']!r}, created as {name!r}"
    assert desc["roleArn"] == role_arn, (
        f"roleArn round-tripped as {desc['roleArn']!r}, created with {role_arn!r}"
    )
    assert desc["type"] == "STANDARD", f"type round-tripped as {desc['type']!r}"

    # Defaults are MATERIALISED, nested structure intact -- a map, not a bare string.
    assert desc.get("loggingConfiguration") == {"level": "OFF", "includeExecutionData": False}, (
        f"an unset loggingConfiguration must come back as the OFF default map, got "
        f"{desc.get('loggingConfiguration')!r}"
    )
    assert desc.get("tracingConfiguration") == {"enabled": False}, (
        f"an unset tracingConfiguration must come back as {{'enabled': False}}, got "
        f"{desc.get('tracingConfiguration')!r}"
    )
    assert desc.get("encryptionConfiguration") == {"type": "AWS_OWNED_KEY"}, (
        f"an unset encryptionConfiguration must come back as the AWS_OWNED_KEY default, got "
        f"{desc.get('encryptionConfiguration')!r}"
    )
    assert desc["status"] == "ACTIVE", f"a freshly created machine should be ACTIVE, got {desc['status']!r}"

    # `revisionId` appears only once a machine has been UPDATED, `description`/`label` only when
    # supplied.
    for absent in ("revisionId", "description", "label"):
        assert absent not in desc, (
            f"{absent!r} must be ABSENT from DescribeStateMachine for a machine created without it "
            f"and never updated; the response carried {desc.get(absent)!r}"
        )

    # The update must CHANGE the definition: an UpdateStateMachine passing back the identical
    # definition and roleArn creates no new revision, and revisionId stays absent.
    changed = json.loads(json.dumps(definition))
    changed["States"]["CheckStatus"]["TimeoutSeconds"] = 42
    sfn.update_state_machine(
        stateMachineArn=sm_arn, definition=json.dumps(changed), roleArn=role_arn,
    )
    after = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert "revisionId" in after, (
        "revisionId must APPEAR after an UpdateStateMachine that changes the definition; the "
        f"response after the update still carried keys {sorted(after)!r}"
    )
    assert json.loads(after["definition"])["States"]["CheckStatus"]["TimeoutSeconds"] == 42, (
        f"the update must have taken effect for the revision to mean anything; the definition is "
        f"{after['definition'][:300]!r}"
    )


def _create_role(ctx, principal, statements):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_name = f"{role_name}-policy"
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
