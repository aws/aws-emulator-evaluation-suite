"""create-table-lsi-projection-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-lsi-projection-type-outside-enum-rejected"
GROUP = "secondary-index"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _drop(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _table_spec(name, projection_type):
    return dict(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "player", "AttributeType": "S"},
            {"AttributeName": "match", "AttributeType": "S"},
            {"AttributeName": "score", "AttributeType": "N"},
        ],
        KeySchema=[
            {"AttributeName": "player", "KeyType": "HASH"},
            {"AttributeName": "match", "KeyType": "RANGE"},
        ],
        LocalSecondaryIndexes=[{
            "IndexName": "player-by-score",
            "KeySchema": [
                {"AttributeName": "player", "KeyType": "HASH"},
                {"AttributeName": "score", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": projection_type},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An LSI ProjectionType outside ALL/INCLUDE/KEYS_ONLY refuses the CreateTable; the KEYS_ONLY
    twin's index answers with key attributes only, and fetches the rest only when asked to.
    """
    ddb = ctx.client("dynamodb")
    refused = ctx.unique_name("sim2real-ddb-lsipt-bad-")
    twin = ctx.unique_name("sim2real-ddb-lsipt-ok-")

    # Registered first so a target that wrongly accepts the refused spec still removes the table.
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, refused), "ResourceNotFoundException"))
    got = _refusal(lambda: ddb.create_table(**_table_spec(refused, "KEYS")))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'KEYS' at "
        "'localSecondaryIndexes.1.member.projection.projectionType' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL, INCLUDE, KEYS_ONLY]",
    ), f"an LSI ProjectionType of 'KEYS' answered {got!r}"

    missing = _refusal(lambda: ddb.describe_table(TableName=refused))
    assert missing == (
        "ResourceNotFoundException",
        f"Requested resource not found: Table: {refused} not found",
    ), f"after the refused CreateTable, DescribeTable answered {missing!r}"

    ddb.create_table(**_table_spec(twin, "KEYS_ONLY"))
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, twin), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=twin, WaiterConfig={"Delay": 2, "MaxAttempts": 120})
    lsis = ddb.describe_table(TableName=twin)["Table"]["LocalSecondaryIndexes"]
    projections = {i["IndexName"]: i["Projection"] for i in lsis}
    assert projections == {"player-by-score": {"ProjectionType": "KEYS_ONLY"}}, (
        f"the twin's LSI projection came back as {projections!r}"
    )

    for match, score, venue in (("m-a", "70", "Arena"), ("m-b", "15", "Field"), ("m-c", "42", "Dome")):
        ddb.put_item(TableName=twin, Item={
            "player": {"S": "p1"}, "match": {"S": match},
            "score": {"N": score}, "venue": {"S": venue},
        })

    projected = ddb.query(
        TableName=twin, IndexName="player-by-score", ConsistentRead=True,
        KeyConditionExpression="player = :p", ExpressionAttributeValues={":p": {"S": "p1"}},
    )["Items"]
    rows = [(i["score"]["N"], i["match"]["S"], sorted(i)) for i in projected]
    assert rows == [
        ("15", "m-b", ["match", "player", "score"]),
        ("42", "m-c", ["match", "player", "score"]),
        ("70", "m-a", ["match", "player", "score"]),
    ], f"the KEYS_ONLY LSI query returned {rows!r}, expected key attributes only, by score"

    # An LSI may fetch unprojected attributes from the base table when every attribute is asked for.
    fetched = ddb.query(
        TableName=twin, IndexName="player-by-score", ConsistentRead=True, Select="ALL_ATTRIBUTES",
        KeyConditionExpression="player = :p AND score > :min",
        ExpressionAttributeValues={":p": {"S": "p1"}, ":min": {"N": "40"}},
    )["Items"]
    venues = [(i["match"]["S"], i.get("venue", {}).get("S")) for i in fetched]
    assert venues == [("m-c", "Dome"), ("m-a", "Arena")], (
        f"an ALL_ATTRIBUTES query on the KEYS_ONLY LSI returned {venues!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
