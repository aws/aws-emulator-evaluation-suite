"""list-contributor-insights-needs-wildcard-resource-table-scoped-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contributor-insights-needs-wildcard-resource-table-scoped-policy-rejected"
GROUP = "auth"
SERVICES = ["dynamodb"]

_ACTIONS = ["dynamodb:DescribeContributorInsights", "dynamodb:ListContributorInsights"]


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone(fn, *codes):
    """A teardown running ``fn`` that treats only the named not-found codes as done."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_table(ddb, name) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _make_role(ctx, iam, name, resource) -> str:
    """A role this account may assume, allowed the two read actions on ``resource`` only."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTIONS, "Resource": resource}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="insights-read", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _gone(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="insights-read"),
            "NoSuchEntity",
        )
    )
    return arn


def _as_role(ctx, sts, arn, session):
    """A DynamoDB client signed as ``arn``; a fresh role's trust propagates, so retry a refusal."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName=session, DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    c = creds["Credentials"]
    return ctx.client(
        "dynamodb",
        creds={
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        },
    )


def _describe_once_effective(client, table):
    """DescribeContributorInsights as a fresh role, retrying only while its policy propagates."""
    for attempt in range(10):
        try:
            return client.describe_contributor_insights(TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _summaries(client, table):
    """(table, index, status) of each summary ListContributorInsights returns for ``table``."""
    listed = client.list_contributor_insights(TableName=table)["ContributorInsightsSummaries"]
    return [
        (s.get("TableName"), s.get("IndexName"), s.get("ContributorInsightsStatus")) for s in listed
    ]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListContributorInsights has no resource type, so only a policy on "*" authorizes it; one on
    the table ARN authorizes DescribeContributorInsights for that table but not the list, which a
    "*" policy reads as the owner does, with the table's insights ENABLED.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Contributor_Insights_IAM.html
    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    table = ctx.unique_name("sim2real-ciauth-")

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"

    owner = ddb.describe_contributor_insights(TableName=table)
    assert (owner["TableName"], owner["ContributorInsightsStatus"]) == (table, "DISABLED"), (
        f"the owner's DescribeContributorInsights gave {owner['TableName']!r}/"
        f"{owner['ContributorInsightsStatus']!r}, expected the new table DISABLED"
    )

    # Only a table with insights on is listed, so turn them on before comparing the lists.
    ddb.update_contributor_insights(TableName=table, ContributorInsightsAction="ENABLE")
    deadline = time.monotonic() + min(180.0, max(10.0, ctx.time_left() - 120.0))
    while True:
        status = ddb.describe_contributor_insights(TableName=table)["ContributorInsightsStatus"]
        if status == "ENABLED":
            break
        assert time.monotonic() < deadline, f"the table's insights stayed {status!r}, not ENABLED"
        time.sleep(2)

    want = [(table, None, "ENABLED")]
    owner_list = _summaries(ddb, table)
    assert owner_list == want, (
        f"the owner's ListContributorInsights returned {owner_list!r}, expected only the table "
        "itself ENABLED"
    )

    wide_name = ctx.unique_name("sim2real-ciwide-")
    wide = _as_role(ctx, sts, _make_role(ctx, iam, wide_name, "*"), "wide")
    got = _describe_once_effective(wide, table)
    assert (got["TableName"], got["ContributorInsightsStatus"]) == (table, "ENABLED"), (
        f"under a '*' policy DescribeContributorInsights gave {got['TableName']!r}/"
        f"{got['ContributorInsightsStatus']!r}"
    )
    wide_list = _summaries(wide, table)
    assert wide_list == want, (
        f"under a '*' policy ListContributorInsights returned {wide_list!r}, expected {want!r}"
    )

    narrow_name = ctx.unique_name("sim2real-cinarrow-")
    narrow = _as_role(ctx, sts, _make_role(ctx, iam, narrow_name, table_arn), "narrow")
    got = _describe_once_effective(narrow, table)
    assert (got["TableName"], got["ContributorInsightsStatus"]) == (table, "ENABLED"), (
        f"under a table-scoped policy DescribeContributorInsights gave {got['TableName']!r}/"
        f"{got['ContributorInsightsStatus']!r}"
    )

    code, message = _refusal(lambda: narrow.list_contributor_insights(TableName=table))
    assert code == "AccessDeniedException", (
        f"ListContributorInsights under a table-scoped policy gave {code!r}"
    )
    # The principal and the account vary by run; the action, the wildcard resource and the
    # reason do not, and the refusal never names the table it was asked about.
    assert message.startswith("User: arn:aws:sts::") and message.endswith(
        " because no identity-based policy allows the dynamodb:ListContributorInsights action"
    ), f"ListContributorInsights under a table-scoped policy gave the message {message!r}"
    assert "is not authorized to perform: dynamodb:ListContributorInsights" in message, (
        f"the refusal does not name the list action: {message!r}"
    )
    assert ":table/* " in message and table not in message, (
        f"the refusal does not name the table wildcard as its resource: {message!r}"
    )

    # The refused list changed nothing: the table's insights stay ENABLED for its owner.
    after = ddb.describe_contributor_insights(TableName=table)
    assert after["ContributorInsightsStatus"] == "ENABLED", (
        f"after the refused list the table's insights read {after['ContributorInsightsStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
