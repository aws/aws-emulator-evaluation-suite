"""update-item-attribute-exists-holds-on-binary-attribute-top-level-and-nested."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-item-attribute-exists-holds-on-binary-attribute-top-level-and-nested"
GROUP = "condition-functions"
SERVICES = ["dynamodb"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn):
    """``(code, message)`` the call is refused with; raises when it is accepted."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update should have been refused but returned {reply!r}")


def _delete_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """attribute_exists holds on a Binary attribute at the top level and inside a map, so
    UpdateItem writes; a missing sibling map key fails the condition and nothing changes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.OperatorsAndFunctions.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-aeb-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "doc", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "doc", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    key = {"doc": {"S": "scan-0042"}}
    digest = bytes(range(0, 256, 17))
    thumb = b"\x89PNG\x00\xff"
    ddb.put_item(
        TableName=table,
        Item={
            **key,
            "digest": {"B": digest},
            "media": {"M": {"thumb": {"B": thumb}, "pages": {"N": "3"}}},
            "rev": {"N": "1"},
        },
    )

    def revise(condition: str):
        return ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="ADD rev :one",
            ConditionExpression=condition,
            ExpressionAttributeValues={":one": {"N": "1"}},
            ReturnValues="UPDATED_NEW",
        )

    top = revise("attribute_exists(digest)")
    assert top["Attributes"] == {"rev": {"N": "2"}}, (
        f"attribute_exists on a top-level Binary returned {top.get('Attributes')!r}"
    )
    nested = revise("attribute_exists(media.thumb)")
    assert nested["Attributes"] == {"rev": {"N": "3"}}, (
        f"attribute_exists on a Binary inside a map returned {nested.get('Attributes')!r}"
    )

    refused = _rejection(lambda: revise("attribute_exists(media.cover)"))
    assert refused == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"attribute_exists on an absent map key gave {refused!r}"
    )

    item = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)["Item"]
    assert item["rev"] == {"N": "3"}, f"rev is {item['rev']!r}, expected 3 after two writes"
    assert item["digest"] == {"B": digest}, f"the Binary read back as {item['digest']!r}"
    assert item["media"]["M"]["thumb"] == {"B": thumb}, (
        f"the nested Binary read back as {item['media']!r}"
    )
    assert "cover" not in item["media"]["M"], f"a refused condition added a key: {item!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
