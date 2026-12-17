"""reregistered-target-drops-the-tag-grant-until-retagged-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reregistered-target-drops-the-tag-grant-until-retagged-rejected"
GROUP = "overly-permissive"
SERVICES = ["application-autoscaling", "iam"]

NAMESPACE = "dynamodb"
DIMENSION = "dynamodb:table:ReadCapacityUnits"
TEAM_KEY = "sim2real-team"
TEAM = "capacity"
SESSION_NAME = "sim2real-retag"
PROPAGATION_S = 120.0


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After a tagged scalable target is deregistered and its triple registered again without tags,
    an aws:ResourceTag grant no longer lets the role update it; tagging the new target restores it.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html
    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/resource-tagging-support.html
    """
    aas = ctx.client("application-autoscaling")
    table = _table(ctx)
    rid = f"table/{table}"
    first_arn = aas.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=rid, ScalableDimension=DIMENSION,
        MinCapacity=1, MaxCapacity=2, Tags={TEAM_KEY: TEAM},
    )["ScalableTargetARN"]
    ctx.on_cleanup(_undo_registration(aas, rid))

    role_name, as_role = _role_client(ctx)
    _retry_while_denied(lambda: as_role.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=rid, ScalableDimension=DIMENSION, MaxCapacity=3))
    assert _bounds(aas, rid) == (1, 3), (
        f"the permitted update left bounds {_bounds(aas, rid)!r}, expected (1, 3)"
    )

    aas.deregister_scalable_target(ServiceNamespace=NAMESPACE, ResourceId=rid,
                                   ScalableDimension=DIMENSION)
    second_arn = aas.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=rid, ScalableDimension=DIMENSION,
        MinCapacity=1, MaxCapacity=2,
    )["ScalableTargetARN"]
    assert second_arn != first_arn, "registering the triple again reused the deregistered ARN"
    assert aas.list_tags_for_resource(ResourceARN=second_arn)["Tags"] == {}, (
        "the registration made without tags carries tags"
    )

    code, message = _denial(lambda: as_role.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=rid, ScalableDimension=DIMENSION, MaxCapacity=4))
    assert code == "AccessDeniedException", (
        f"updating the untagged re-registration answered {code!r}: {message!r}"
    )
    message = message or ""
    assert message.startswith("User: arn:") and message.endswith(
        "because no identity-based policy allows the "
        "application-autoscaling:RegisterScalableTarget action"
    ), f"the denial is not the identity-policy refusal: {message!r}"
    assert "is not authorized to perform: application-autoscaling:RegisterScalableTarget" in (
        message), f"the denial does not name the refused action: {message!r}"
    assert f"/{role_name}/" in message, f"the denial does not name the calling role: {message!r}"
    assert _bounds(aas, rid) == (1, 2), (
        f"the denied update changed the bounds to {_bounds(aas, rid)!r}"
    )

    aas.tag_resource(ResourceARN=second_arn, Tags={TEAM_KEY: TEAM})
    reply = _retry_while_denied(lambda: as_role.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=rid, ScalableDimension=DIMENSION, MaxCapacity=4))
    assert reply["ScalableTargetARN"] == second_arn, (
        "the update after retagging answered for a different target ARN"
    )
    assert _bounds(aas, rid) == (1, 4), (
        f"after retagging the update left bounds {_bounds(aas, rid)!r}, expected (1, 4)"
    )


def _bounds(aas, rid):
    seen = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=NAMESPACE, ResourceIds=[rid], ScalableDimension=DIMENSION):
        seen.extend(page["ScalableTargets"])
    assert len(seen) == 1, f"expected one target for the triple, found {len(seen)}"
    return seen[0]["MinCapacity"], seen[0]["MaxCapacity"]


def _denial(call):
    """(code, message) of the refusal; an accepted call raises."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected AccessDeniedException, the call returned {reply!r}")


def _undo_registration(aas, rid):
    def undo():
        try:
            aas.deregister_scalable_target(ServiceNamespace=NAMESPACE, ResourceId=rid,
                                           ScalableDimension=DIMENSION)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ObjectNotFoundException":
                raise
    return undo


def _table(ctx):
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-xsvc-retag-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def delete():
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})

    ctx.on_cleanup(delete)
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})
    return name


def _role_client(ctx):
    """A new role whose only grant is RegisterScalableTarget on targets tagged TEAM_KEY=TEAM."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-xsvc-retag-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def delete_role():
        for step in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="by-team-tag"),
                     lambda: iam.delete_role(RoleName=name)):
            try:
                step()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(delete_role)
    iam.put_role_policy(
        RoleName=name, PolicyName="by-team-tag",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "application-autoscaling:RegisterScalableTarget",
            "Resource": "*",
            "Condition": {"StringEquals": {f"aws:ResourceTag/{TEAM_KEY}": TEAM}}}]}),
    )
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName=SESSION_NAME)["Credentials"]
            break
        except ClientError as exc:
            # The new role's trust policy becomes assumable only after IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    return name, ctx.client("application-autoscaling", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _retry_while_denied(call):
    """Bounded retry of AccessDeniedException while a new grant or tag takes effect."""
    deadline = time.monotonic() + PROPAGATION_S
    attempt = 0
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            attempt += 1
            if attempt >= 10 or time.monotonic() > deadline:
                raise AssertionError(
                    f"still denied after {attempt} tries: {exc.response['Error'].get('Message')!r}"
                ) from exc
            time.sleep(min(2 ** attempt, 20))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
