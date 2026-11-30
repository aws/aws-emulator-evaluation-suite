"""update-add-binary-set-merges-into-binary-set-attribute."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-add-binary-set-merges-into-binary-set-attribute"
GROUP = "update-expression"
SERVICES = ["dynamodb"]

_SEED = [b"\x00\x01", b"\xfe\xff", b"pq"]
_MORE = [b"\xfe\xff", b"\x7f"]


def _remove_table(ddb, name: str):
    def go() -> None:
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return go


def _refused_with(call) -> tuple[str, str]:
    """Code and message of a call expected to fail; success raises with the response."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"call succeeded where a refusal was expected: {answer!r}")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """ADD of a Binary Set onto a Binary Set attribute merges members byte-exactly with no
    duplicate; a String Set operand of the same text onto that attribute is refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.UpdateExpressions.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-addbs-")
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_remove_table(ddb, name))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )

    key = {"pk": {"S": "blob-holder"}}
    ddb.put_item(TableName=name, Item={**key, "chunks": {"BS": _SEED}})

    merged = ddb.update_item(
        TableName=name,
        Key=key,
        UpdateExpression="ADD chunks :more",
        ExpressionAttributeValues={":more": {"BS": _MORE}},
        ReturnValues="UPDATED_NEW",
    )["Attributes"]["chunks"]
    want = set(_SEED) | set(_MORE)
    assert set(merged) == {"BS"}, f"the merged attribute came back typed {sorted(merged)!r}"
    assert sorted(merged["BS"]) == sorted(want), (
        f"UPDATED_NEW held {sorted(merged['BS'])!r}, expected the union {sorted(want)!r}"
    )

    stored = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]["chunks"]
    assert set(stored) == {"BS"}, f"the stored attribute is typed {sorted(stored)!r}, not BS"
    assert len(stored["BS"]) == len(want), (
        f"{len(stored['BS'])} members stored; the shared member must appear once of {len(want)}"
    )
    assert set(stored["BS"]) == want, f"stored members {sorted(stored['BS'])!r} != {sorted(want)!r}"

    got = _refused_with(
        lambda: ddb.update_item(
            TableName=name,
            Key=key,
            UpdateExpression="ADD chunks :text",
            ExpressionAttributeValues={":text": {"SS": ["pq", "zz"]}},
        )
    )
    assert got == (
        "ValidationException",
        "An operand in the update expression has an incorrect data type",
    ), f"ADD of a String Set onto a Binary Set answered {got!r}"

    again = ddb.get_item(TableName=name, Key=key, ConsistentRead=True)["Item"]["chunks"]
    assert set(again) == {"BS"} and sorted(again["BS"]) == sorted(stored["BS"]), (
        f"the refused ADD altered the set from {stored!r} to {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
