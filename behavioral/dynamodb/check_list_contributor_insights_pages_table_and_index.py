"""list-contributor-insights-pages-table-and-index."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contributor-insights-pages-table-and-index"
GROUP = "pagination"
SERVICES = ["dynamodb"]

_INDEX = "by-region"


def _guarded(undo, *gone: str):
    """Cleanup that re-raises any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple:
    """(code, message) of the refusal ``fn`` meets; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _insights(ddb, table: str, index: str | None) -> str:
    extra = {"IndexName": index} if index else {}
    return ddb.describe_contributor_insights(TableName=table, **extra)["ContributorInsightsStatus"]


def _drop_table(ddb, name: str) -> None:
    _guarded(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With insights on a table and its index, a one-entry page of the table's listing returns a
    token whose next page holds the other entry and no token, and an unissued token is refused.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ListContributorInsights.html
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-cipage-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "region", "AttributeType": "S"}],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 120})

    before = ddb.list_contributor_insights(TableName=table, MaxResults=1)
    assert before["ContributorInsightsSummaries"] == [] and "NextToken" not in before, (
        f"with insights never enabled the table's listing was {before!r}")

    for index in (None, _INDEX):
        extra = {"IndexName": index} if index else {}
        ddb.update_contributor_insights(TableName=table, ContributorInsightsAction="ENABLE", **extra)
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 90.0)
    while True:
        states = (_insights(ddb, table, None), _insights(ddb, table, _INDEX))
        if states == ("ENABLED", "ENABLED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"contributor insights never reached ENABLED: {states!r}")
        time.sleep(2)

    first = ddb.list_contributor_insights(TableName=table, MaxResults=1)
    page1 = first["ContributorInsightsSummaries"]
    assert len(page1) == 1, f"a page of size 1 held {len(page1)} entries: {page1!r}"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"a full first page carried no NextToken: {first!r}"

    second = ddb.list_contributor_insights(TableName=table, MaxResults=1, NextToken=token)
    page2 = second["ContributorInsightsSummaries"]
    assert len(page2) == 1, f"the continuation page held {len(page2)} entries: {page2!r}"
    assert "NextToken" not in second, f"the last page still carried a token: {second!r}"

    seen = [(s["TableName"], s.get("IndexName"), s["ContributorInsightsStatus"])
            for s in page1 + page2]
    want = {(table, None, "ENABLED"), (table, _INDEX, "ENABLED")}
    assert len(set(seen)) == len(seen) and set(seen) == want, (
        f"the two pages listed {seen!r}, expected the table and its index once each")

    whole = ddb.list_contributor_insights(TableName=table)
    unpaged = {(s["TableName"], s.get("IndexName")) for s in whole["ContributorInsightsSummaries"]}
    assert unpaged == {(table, None), (table, _INDEX)} and "NextToken" not in whole, (
        f"an unpaged listing returned {whole!r}")

    got = _rejection(lambda: ddb.list_contributor_insights(
        TableName=table, MaxResults=1, NextToken="never-issued"))
    assert got == ("ValidationException", "The provided next token is invalid"), (
        f"a token the service never issued gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
