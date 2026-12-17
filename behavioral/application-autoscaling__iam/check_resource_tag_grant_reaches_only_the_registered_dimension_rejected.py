"""resource-tag-grant-reaches-only-the-registered-dimension-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-grant-reaches-only-the-registered-dimension-rejected"
GROUP = "overly-permissive"
SERVICES = ["application-autoscaling", "iam"]

NAMESPACE = "dynamodb"
READ_DIM = "dynamodb:table:ReadCapacityUnits"
WRITE_DIM = "dynamodb:table:WriteCapacityUnits"
TAG_KEY = "sim2real-owner"
TAG_VALUE = "granted"
SESSION = "sim2real-tag-scoped"
GRANT_WAIT_S = 120.0


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RegisterScalableTarget grant on aws:ResourceTag updates the tagged target of one dimension
    but is denied a new dimension of the same table, which is a separate target, until that
    triple is registered with the tag.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html
    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/resource-tagging-support.html
    """
    aas = ctx.client("application-autoscaling")
    table = _provisioned_table(ctx)
    resource_id = f"table/{table}"

    read_arn = aas.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=READ_DIM,
        MinCapacity=1, MaxCapacity=2, Tags={TAG_KEY: TAG_VALUE},
    )["ScalableTargetARN"]
    ctx.on_cleanup(_deregister(aas, resource_id, READ_DIM))

    role_name, scoped = _tag_scoped_client(ctx)

    # Updating the tagged triple is allowed; the first call also waits out IAM propagation.
    updated = _first_permitted_use(lambda: scoped.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=READ_DIM,
        MaxCapacity=3))
    assert updated["ScalableTargetARN"] == read_arn, (
        "re-registering the same resource, dimension and namespace returned a different target ARN"
    )
    read_target = _only_target(aas, resource_id, READ_DIM)
    assert (read_target["MinCapacity"], read_target["MaxCapacity"]) == (1, 3), (
        f"the update left bounds {(read_target['MinCapacity'], read_target['MaxCapacity'])!r}, "
        "expected the unspecified minimum kept at 1 and the maximum raised to 3"
    )

    # The write dimension of the same table is a different, still untagged, target.
    code, message = _refusal(lambda: scoped.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=WRITE_DIM,
        MinCapacity=1, MaxCapacity=2))
    assert code == "AccessDeniedException", (
        f"registering the untagged write dimension answered {code!r}: {message!r}"
    )
    message = message or ""
    assert message.startswith("User: arn:") and message.endswith(
        "because no identity-based policy allows the "
        "application-autoscaling:RegisterScalableTarget action"
    ), f"the denial is not the identity-policy refusal: {message!r}"
    assert "is not authorized to perform: application-autoscaling:RegisterScalableTarget" in (
        message), f"the denial does not name the refused action: {message!r}"
    assert f"/{role_name}/" in message, f"the denial does not name the calling role: {message!r}"
    assert _targets(aas, resource_id, WRITE_DIM) == [], (
        "the denied registration left a write-capacity target behind"
    )

    # Once the write triple exists with the tag, the identical call is an update and is allowed.
    write_arn = aas.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=WRITE_DIM,
        MinCapacity=1, MaxCapacity=2, Tags={TAG_KEY: TAG_VALUE},
    )["ScalableTargetARN"]
    ctx.on_cleanup(_deregister(aas, resource_id, WRITE_DIM))
    assert write_arn != read_arn, "the read and write dimensions share one target ARN"
    again = scoped.register_scalable_target(
        ServiceNamespace=NAMESPACE, ResourceId=resource_id, ScalableDimension=WRITE_DIM,
        MinCapacity=1, MaxCapacity=2)
    assert again["ScalableTargetARN"] == write_arn, (
        "the permitted write-dimension update returned a different target ARN"
    )
    every = {t["ScalableDimension"]: t["ScalableTargetARN"]
             for t in _targets(aas, resource_id, None)}
    assert every == {READ_DIM: read_arn, WRITE_DIM: write_arn}, (
        f"the table holds targets for dimensions {sorted(every)!r}, expected exactly the two"
    )


def _targets(aas, resource_id, dimension):
    kwargs = {"ServiceNamespace": NAMESPACE, "ResourceIds": [resource_id]}
    if dimension:
        kwargs["ScalableDimension"] = dimension
    found = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(**kwargs):
        found.extend(page["ScalableTargets"])
    return found


def _only_target(aas, resource_id, dimension):
    found = _targets(aas, resource_id, dimension)
    assert len(found) == 1, f"{len(found)} targets for one resource, dimension and namespace"
    return found[0]


def _refusal(call):
    """(code, message) of the refused call; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _deregister(aas, resource_id, dimension):
    def undo():
        try:
            aas.deregister_scalable_target(ServiceNamespace=NAMESPACE, ResourceId=resource_id,
                                           ScalableDimension=dimension)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ObjectNotFoundException":
                raise
    return undo


def _provisioned_table(ctx):
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-xsvc-aastag-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def drop():
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})

    ctx.on_cleanup(drop)
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20})
    return name


def _tag_scoped_client(ctx):
    """A fresh role allowed RegisterScalableTarget only on targets tagged with TAG_KEY."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role_name = ctx.unique_name("sim2real-xsvc-aastag-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove_role():
        for undo in (lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tag-scoped"),
                     lambda: iam.delete_role(RoleName=role_name)):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(remove_role)
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "application-autoscaling:RegisterScalableTarget",
        "Resource": "*",
        "Condition": {"StringEquals": {f"aws:ResourceTag/{TAG_KEY}": TAG_VALUE}},
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="tag-scoped",
                        PolicyDocument=json.dumps(grant))
    creds = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            break
        except ClientError as exc:
            # A just-created role's trust is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    client = ctx.client("application-autoscaling", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return role_name, client


def _first_permitted_use(call):
    """Retry AccessDeniedException, boundedly, while the new role's policy propagates."""
    deadline = time.monotonic() + GRANT_WAIT_S
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise AssertionError(
                    f"the tag-scoped grant was still denied: {exc.response['Error'].get('Message')!r}"
                ) from exc
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable: the retry loop returns or raises")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
