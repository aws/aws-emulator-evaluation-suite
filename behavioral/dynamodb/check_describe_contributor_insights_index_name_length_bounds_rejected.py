"""describe-contributor-insights-index-name-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-contributor-insights-index-name-length-bounds-rejected'
GROUP = 'contributor-insights'
SERVICES = ['dynamodb']


def _code_and_message(fn) -> tuple[str, str]:
    """What the service refused ``fn`` with; raises if it was answered instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"no refusal came back; the answer was {out!r}")


def _table_teardown(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeContributorInsights answers for indexes named with exactly 3 and 255 characters
    and refuses an index name of 2 or 256 characters with a length validation error.
    """
    ddb = ctx.client("dynamodb")
    # Client-side validation would stop the short name before it reaches the service.
    raw = ctx.client("dynamodb", config=Config(parameter_validation=False))
    table = ctx.unique_name("sim2real-ciname-")
    shortest = "ix3"
    longest = "x" * 255

    def gsi(name: str) -> dict:
        return {
            "IndexName": name,
            "KeySchema": [{"AttributeName": "alt", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "alt", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        GlobalSecondaryIndexes=[gsi(shortest), gsi(longest)],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _table_teardown(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    for name in (shortest, longest):
        out = ddb.describe_contributor_insights(TableName=table, IndexName=name)
        assert (out["TableName"], out["IndexName"], out["ContributorInsightsStatus"]) == (
            table, name, "DISABLED"
        ), f"index of {len(name)} characters described as {out!r}"

    too_long = "x" * 256
    got = _code_and_message(
        lambda: ddb.describe_contributor_insights(TableName=table, IndexName=too_long)
    )
    assert got == (
        "ValidationException",
        "IndexName must be at least 3 characters long and at most 255 characters long",
    ), f"a 256-character index name was answered with {got!r}"

    too_short = "ix"
    got = _code_and_message(
        lambda: raw.describe_contributor_insights(TableName=table, IndexName=too_short)
    )
    assert got == (
        "ValidationException",
        "IndexName must be at least 3 characters long and at most 255 characters long",
    ), f"a 2-character index name was answered with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
