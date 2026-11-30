"""update-contributor-insights-lowercase-action-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-contributor-insights-lowercase-action-rejected"
GROUP = "contributor-insights"
SERVICES = ["dynamodb"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"UpdateContributorInsights was expected to be refused but returned {answer!r}")


def _drop_table(ddb, name):
    """Delete the table and wait until it is gone; only ResourceNotFound counts as gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _status_becomes(ddb, table, want, budget_s=240):
    """Poll DescribeContributorInsights until the table's status is ``want``."""
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        seen = ddb.describe_contributor_insights(TableName=table)["ContributorInsightsStatus"]
        if seen == want:
            return
        time.sleep(5)
    raise AssertionError(f"contributor insights stayed {seen!r}, never reached {want!r}")


@tags(
    "axis:rejection", "cap:c2", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """UpdateContributorInsights refuses the lowercase action 'enable' (the enum is
    case-sensitive) and the table stays DISABLED; the action 'ENABLE' then turns it on.
    """
    ddb = ctx.client("dynamodb")
    table = ctx.unique_name("sim2real-ddb-ciaction-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )

    got = _refusal(lambda: ddb.update_contributor_insights(
        TableName=table, ContributorInsightsAction="enable",
    ))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'enable' at 'contributorInsightsAction' failed to "
        "satisfy constraint: Member must satisfy enum value set: [ENABLE, DISABLE]",
    ), f"the lowercase action answered {got!r}"

    before = ddb.describe_contributor_insights(TableName=table)["ContributorInsightsStatus"]
    assert before == "DISABLED", f"after the refused update the status reads {before!r}"

    accepted = ddb.update_contributor_insights(TableName=table, ContributorInsightsAction="ENABLE")
    assert accepted["TableName"] == table, f"ENABLE answered for table {accepted.get('TableName')!r}"
    _status_becomes(ddb, table, "ENABLED")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
