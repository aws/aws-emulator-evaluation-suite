"""tag-key-or-value-over-its-length-limit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-key-or-value-over-its-length-limit-rejected"
GROUP = "tagging"
SERVICES = ["application-autoscaling"]

_NAMESPACE = "dynamodb"
_DIMENSION = "dynamodb:table:ReadCapacityUnits"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_table(ddb, table):
    """Delete the table, waiting out an in-progress update; only not-found counts as gone."""
    for attempt in range(8):
        try:
            ddb.delete_table(TableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


def _drop_target(aas, resource_id):
    try:
        aas.deregister_scalable_target(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource adds a 128-character key with a 256-character value to an untagged target, but
    refuses a 129-character key or a 257-character value and leaves the target's tags unchanged.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/resource-tagging-support.html
    Reference: https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/allocation-tag-restrictions.html
    """
    ddb = ctx.client("dynamodb")
    aas = ctx.client("application-autoscaling")

    table = ctx.unique_name("sim2real-aas-taglen-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        BillingMode="PROVISIONED",
        ProvisionedThroughput={"ReadCapacityUnits": 1, "WriteCapacityUnits": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    resource_id = f"table/{table}"
    target_arn = aas.register_scalable_target(
        ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_DIMENSION,
        MinCapacity=1, MaxCapacity=3,
    )["ScalableTargetARN"]
    ctx.on_cleanup(lambda: _drop_target(aas, resource_id))

    before = aas.list_tags_for_resource(ResourceARN=target_arn)["Tags"]
    assert before == {}, f"a target registered without tags lists {len(before)} tag(s)"

    long_key = "k" * 129
    over_key = _refusal(lambda: aas.tag_resource(ResourceARN=target_arn, Tags={long_key: "v"}))
    assert over_key == (
        "ValidationException",
        f"1 validation error detected: Value '{{{long_key}=v}}' at 'tags' failed to satisfy "
        "constraint: Map keys must satisfy constraint: [Member must have length less than or "
        "equal to 128, Member must have length greater than or equal to 1]",
    ), f"a 129-character tag key was refused with {over_key!r}"

    long_value = "v" * 257
    over_value = _refusal(lambda: aas.tag_resource(ResourceARN=target_arn, Tags={"k": long_value}))
    assert over_value == (
        "ValidationException",
        f"1 validation error detected: Value '{{k={long_value}}}' at 'tags' failed to satisfy "
        "constraint: Map value must satisfy constraint: [Member must have length less than or "
        "equal to 256, Member must have length greater than or equal to 0]",
    ), f"a 257-character tag value was refused with {over_value!r}"

    unchanged = aas.list_tags_for_resource(ResourceARN=target_arn)["Tags"]
    assert unchanged == {}, (
        f"the refused requests left {sorted(k[:8] for k in unchanged)!r} on the target"
    )

    at_limit = {"k" * 128: "v" * 256}
    aas.tag_resource(ResourceARN=target_arn, Tags=at_limit)
    after = aas.list_tags_for_resource(ResourceARN=target_arn)["Tags"]
    assert after == at_limit, (
        f"after tagging at the limits the target lists keys of lengths "
        f"{sorted(len(k) for k in after)!r} with values of lengths "
        f"{sorted(len(v) for v in after.values())!r}; expected one 128-character key, 256 value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
