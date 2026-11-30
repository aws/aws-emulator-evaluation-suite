"""describe-contributor-insights-index-name-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-contributor-insights-index-name-pattern-rejected"
GROUP = "contributor-insights"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeContributorInsights refuses an IndexName with a character outside [a-zA-Z0-9_.-],
    and answers for the same table's real GSI, whose name uses each permitted punctuation mark.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-ciidx-")
    index = "by_owner.v-1"
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "docId", "AttributeType": "S"},
            {"AttributeName": "owner", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "docId", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[{
            "IndexName": index,
            "KeySchema": [{"AttributeName": "owner", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    control = ddb.describe_contributor_insights(TableName=table, IndexName=index)
    seen = (control["TableName"], control["IndexName"], control["ContributorInsightsStatus"])
    assert seen == (table, index, "DISABLED"), (
        f"DescribeContributorInsights for the table's GSI answered {seen!r}"
    )

    got = _refusal(lambda: ddb.describe_contributor_insights(TableName=table, IndexName="by owner"))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'by owner' at 'indexName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.-]+",
    ), f"an IndexName containing a space answered {got!r}"

    # The refusal is about the name's characters: the table and its index are unaffected.
    again = ddb.describe_contributor_insights(TableName=table, IndexName=index)
    assert again["ContributorInsightsStatus"] == "DISABLED", (
        f"after the refusal the GSI reports {again['ContributorInsightsStatus']!r}"
    )
    names = [g["IndexName"] for g in ddb.describe_table(TableName=table)["Table"]["GlobalSecondaryIndexes"]]
    assert names == [index], f"the table's GSIs are now {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
