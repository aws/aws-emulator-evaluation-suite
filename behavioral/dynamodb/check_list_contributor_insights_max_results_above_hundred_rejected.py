"""list-contributor-insights-max-results-above-hundred-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contributor-insights-max-results-above-hundred-rejected"
GROUP = "contributor-insights"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; acceptance raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _await_active(ddb, table: str, budget_s: float = 240.0) -> dict:
    """DescribeTable's Table once its status is ACTIVE; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = ddb.describe_table(TableName=table)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"table stayed {desc['TableStatus']!r} for {budget_s}s")
        time.sleep(3)


def _insights_status(ddb, table: str, budget_s: float = 300.0) -> str:
    """The table's Contributor Insights status once it is no longer in a transitional state."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ddb.describe_contributor_insights(TableName=table)["ContributorInsightsStatus"]
        if status in ("ENABLED", "DISABLED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"Contributor Insights stayed {status!r} for {budget_s}s")
        time.sleep(5)


def _drop(ddb, table: str) -> None:
    """Delete ``table`` once it can be deleted and wait until DynamoDB reports it gone."""
    try:
        _await_active(ddb, table)
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _switch_off(ddb, table: str) -> None:
    """Disable Contributor Insights on ``table`` once enabling has settled, and wait for it."""
    try:
        if _insights_status(ddb, table) == "ENABLED":
            ddb.update_contributor_insights(TableName=table, ContributorInsightsAction="DISABLE")
            _insights_status(ddb, table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListContributorInsights refuses MaxResults 101 with a ValidationException, while MaxResults
    100, the documented ceiling, lists the table's enabled Contributor Insights rule.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-cimax-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "device", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "device", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    _await_active(ddb, table)

    ddb.update_contributor_insights(TableName=table, ContributorInsightsAction="ENABLE")
    ctx.on_cleanup(lambda t=table: _switch_off(ddb, t))
    status = _insights_status(ddb, table)
    assert status == "ENABLED", f"enabling Contributor Insights settled at {status!r}"

    got = _refusal(lambda: ddb.list_contributor_insights(TableName=table, MaxResults=101))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '101' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 100",
    ), f"MaxResults 101 was answered with {got!r}"

    listed = ddb.list_contributor_insights(TableName=table, MaxResults=100)
    rows = [(s.get("TableName"), s.get("IndexName"), s.get("ContributorInsightsStatus"))
            for s in listed["ContributorInsightsSummaries"]]
    assert rows == [(table, None, "ENABLED")], (
        f"MaxResults 100 listed {len(rows)} summaries for the table: {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
