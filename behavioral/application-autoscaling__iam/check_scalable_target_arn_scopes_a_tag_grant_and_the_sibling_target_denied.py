"""scalable-target-arn-scopes-a-tag-grant-and-the-sibling-target-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scalable-target-arn-scopes-a-tag-grant-and-the-sibling-target-denied"
GROUP = "permissions"
SERVICES = ["application-autoscaling", "iam"]

_POLICY_NAME = "tag-one-scalable-target"
_DIMENSIONS = ("dynamodb:table:ReadCapacityUnits", "dynamodb:table:WriteCapacityUnits")
_NOT_YET = frozenset({
    "InvalidClientTokenId", "UnrecognizedClientException", "InvalidSignatureException",
    "AccessDeniedException",
})
_KEY_NOT_YET = _NOT_YET - {"AccessDeniedException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, *, attempts: int = 10):
    """(code, message) of the error ``fn`` raises once IAM honours the new key; a success raises."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _KEY_NOT_YET or attempt == attempts - 1:
                return code, exc.response["Error"]["Message"]
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _after_grant_settles(call, *, attempts: int = 10):
    """Run ``call`` until IAM honours the new key and grant, backing off from 1 s."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _principal(ctx, iam, policy: dict):
    """An IAM user carrying only ``policy`` inline, and the credentials it signs with."""
    name = ctx.unique_name("sim2real-xsvc-aas-")[:64]
    arn = iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    iam.put_user_policy(UserName=name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=name, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id), "NoSuchEntity"
    ))
    return arn, {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 20}
    )


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """RegisterScalableTarget returns a ScalableTargetARN that DescribeScalableTargets repeats
    and IAM accepts as the resource: a TagResource grant on one target's ARN tags it, while
    the same table's other dimension, a distinct target, is denied and stays untagged."""
    aas = ctx.client("application-autoscaling")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")

    table = ctx.unique_name("sim2real-xsvc-aas-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    resource_id = f"table/{table}"
    arns = {}
    for dimension in _DIMENSIONS:
        reg = aas.register_scalable_target(
            ServiceNamespace="dynamodb", ResourceId=resource_id, ScalableDimension=dimension,
            MinCapacity=1, MaxCapacity=2,
        )
        ctx.on_cleanup(_teardown(
            lambda d=dimension: aas.deregister_scalable_target(
                ServiceNamespace="dynamodb", ResourceId=resource_id, ScalableDimension=d
            ),
            "ObjectNotFoundException",
        ))
        arns[dimension] = reg.get("ScalableTargetARN")

    shape = re.compile(
        rf"^arn:aws[a-z-]*:application-autoscaling:{re.escape(ctx.region)}:{ctx.account}"
        r":scalable-target/[A-Za-z0-9]+$"
    )
    for dimension, arn in arns.items():
        assert arn and shape.match(arn), (
            f"RegisterScalableTarget for {dimension} returned ScalableTargetARN of unexpected "
            f"shape (length {len(arn or '')}, prefix {(arn or '')[:40]!r})"
        )
    granted, withheld = arns[_DIMENSIONS[0]], arns[_DIMENSIONS[1]]
    assert granted != withheld, "the two dimensions of one table were given the same target ARN"

    described = {}
    for page in aas.get_paginator("describe_scalable_targets").paginate(
        ServiceNamespace="dynamodb", ResourceIds=[resource_id]
    ):
        for target in page["ScalableTargets"]:
            described[target["ScalableDimension"]] = target.get("ScalableTargetARN")
    assert described == arns, (
        f"DescribeScalableTargets reports {sorted(described)} with ARNs matching the "
        f"registered ones: {[described.get(d) == a for d, a in arns.items()]}"
    )

    _, creds = _principal(ctx, iam, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["application-autoscaling:TagResource",
                       "application-autoscaling:ListTagsForResource"],
            "Resource": granted,
        }],
    })
    as_user = ctx.client("application-autoscaling", creds=creds)

    marker = {"owner": "granted-dimension"}
    _after_grant_settles(lambda: as_user.tag_resource(ResourceARN=granted, Tags=marker))
    seen = as_user.list_tags_for_resource(ResourceARN=granted)["Tags"]
    assert seen.get("owner") == "granted-dimension", (
        f"the granted target's tags read back as {seen!r} after TagResource"
    )

    got = _refusal(lambda: as_user.tag_resource(ResourceARN=withheld, Tags=marker))
    action = "application-autoscaling:TagResource"
    code, message = got
    assert code == "AccessDeniedException", (
        f"TagResource on the sibling target answered {code!r}, expected AccessDeniedException"
    )
    tail = f"because no identity-based policy allows the {action} action"
    assert message.startswith("User: ") and message.endswith(tail), (
        f"TagResource on the sibling target was refused with {message!r}, "
        f"expected 'User: <caller>' through {tail!r}"
    )
    assert f"is not authorized to perform: {action} on resource: " in message, (
        "TagResource on the sibling target was refused with a message "
        f"not naming {action}: {message!r}"
    )

    untouched = aas.list_tags_for_resource(ResourceARN=withheld)["Tags"]
    assert "owner" not in untouched, (
        f"the denied TagResource still tagged the sibling target: {untouched!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
