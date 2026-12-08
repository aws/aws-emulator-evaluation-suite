"""list-contributor-insights-table-scoped-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-contributor-insights-table-scoped-grant-rejected"
GROUP = "contributor-insights-authorization"
SERVICES = ["dynamodb"]

_SESSION = "sim2real-ci-reader"
_POLICY = "contributor-insights-read"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) that ``fn`` raised; a success raises AssertionError naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be denied, but it returned {result!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _grant(table_arn: str, list_resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "dynamodb:DescribeContributorInsights",
             "Resource": table_arn},
            {"Effect": "Allow", "Action": "dynamodb:ListContributorInsights",
             "Resource": list_resource},
        ],
    })


def _until_allowed(call, what: str, denied_code: str = "AccessDeniedException",
                   attempts: int = 10):
    """``call()`` retried with backoff past ``denied_code`` while a new grant propagates."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied_code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 10.0)
    raise AssertionError(f"{what} never became allowed")


def _reader(ctx, iam, sts, role: str, grant: str):
    """A DynamoDB client signed as a new role, trusted by this account, holding only ``grant``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=grant)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"
    ))
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        f"assuming role {role}", denied_code="AccessDenied",
    )
    return ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListContributorInsights is authorized against every table, not the one it names: a grant on
    the table's ARN is denied for it while it allows DescribeContributorInsights, and "*" allows it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Contributor_Insights_IAM.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    table = ctx.unique_name("sim2real-ciauth-")
    role = ctx.unique_name("sim2real-ciauth-")

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    scoped = _reader(ctx, iam, sts, f"{role}-tbl", _grant(table_arn, table_arn))
    wildcard = _reader(ctx, iam, sts, f"{role}-all", _grant(table_arn, "*"))

    for who, client in (("table-scoped", scoped), ("wildcard", wildcard)):
        described = _until_allowed(
            lambda c=client: c.describe_contributor_insights(TableName=table),
            f"DescribeContributorInsights under the {who} grant",
        )
        assert (described.get("TableName"), described.get("ContributorInsightsStatus")) == (
            table, "DISABLED"), (
            f"the {who} grant should describe the table's insights as DISABLED, got {described!r}"
        )

    action = "dynamodb:ListContributorInsights"
    on_resource = f" is not authorized to perform: {action} on resource: arn:"
    no_allow = f":table/* because no identity-based policy allows the {action} action"
    code, message = _refusal(lambda: scoped.list_contributor_insights(TableName=table))
    assert code == "AccessDeniedException" and message.startswith(
        "User: arn:") and on_resource in message and message.endswith(no_allow), (
        f"ListContributorInsights under a table-scoped grant answered {code!r}, {message!r}"
    )

    listed = _until_allowed(
        lambda: wildcard.list_contributor_insights(TableName=table),
        'ListContributorInsights under a grant on "*"',
    )
    summaries = listed.get("ContributorInsightsSummaries")
    assert summaries == [], (
        f"listing filtered to a table whose insights are DISABLED returned {summaries!r}, "
        f"expected no summaries"
    )
    code, message = _refusal(lambda: scoped.list_contributor_insights())
    assert code == "AccessDeniedException" and message.startswith(
        "User: arn:") and on_resource in message and message.endswith(no_allow), (
        f"an unfiltered ListContributorInsights under the table grant answered {code!r}, "
        f"{message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
