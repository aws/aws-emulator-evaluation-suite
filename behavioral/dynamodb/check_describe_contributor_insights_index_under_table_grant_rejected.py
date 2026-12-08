"""describe-contributor-insights-index-under-table-grant-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-contributor-insights-index-under-table-grant-rejected"
GROUP = "contributor-insights-authorization"
SERVICES = ["dynamodb"]

_SESSION = "sim2real-ci-index"
_POLICY = "insights-describe"
_INDEX = "by-region"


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


def _denial(fn) -> tuple[str, str]:
    """(code, message) ``fn`` raised; an unexpected success raises AssertionError with the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected an authorization refusal, the call returned {result!r}")


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _retry_denied(call, what: str, code: str, tries: int = 10):
    """``call()`` retried with growing pauses while ``code`` says a fresh grant has not landed."""
    pause = 2.0
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    raise AssertionError(f"{what} was still refused after {tries} tries")


def _signed_as(ctx, iam, sts, role: str, resources: list) -> object:
    """A DynamoDB client for a new role allowed DescribeContributorInsights on ``resources`` only."""
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    })
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:DescribeContributorInsights",
                       "Resource": resources}],
    })
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=grant)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"
    ))
    creds = _retry_denied(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION)["Credentials"],
        f"AssumeRole of {role}", "AccessDenied",
    )
    return ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeContributorInsights naming a global secondary index is authorized against the index
    resource: a grant on the table alone answers for the table and is denied for its index.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Contributor_Insights_IAM.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    table = ctx.unique_name("sim2real-ciidx-")
    role = ctx.unique_name("sim2real-ciidx-")

    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "region", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": _INDEX,
            "KeySchema": [{"AttributeName": "region", "KeyType": "HASH"}],
            "Projection": {"ProjectionType": "KEYS_ONLY"},
        }],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    index_arn = f"{table_arn}/index/{_INDEX}"

    table_only = _signed_as(ctx, iam, sts, f"{role}-t", [table_arn])
    with_index = _signed_as(ctx, iam, sts, f"{role}-i", [table_arn, index_arn])

    for who, client in (("table-only", table_only), ("table-and-index", with_index)):
        seen = _retry_denied(
            lambda c=client: c.describe_contributor_insights(TableName=table),
            f"table-level describe under the {who} grant", "AccessDeniedException",
        )
        assert (seen.get("TableName"), seen.get("ContributorInsightsStatus")) == (
            table, "DISABLED"), f"the {who} grant described the table as {seen!r}"

    on_index = _retry_denied(
        lambda: with_index.describe_contributor_insights(TableName=table, IndexName=_INDEX),
        "index-level describe under the grant naming the index", "AccessDeniedException",
    )
    assert (on_index.get("TableName"), on_index.get("IndexName"),
            on_index.get("ContributorInsightsStatus")) == (table, _INDEX, "DISABLED"), (
        f"the grant naming the index described it as {on_index!r}"
    )

    code, message = _denial(lambda: table_only.describe_contributor_insights(TableName=table,
                                                                             IndexName=_INDEX))
    action = "dynamodb:DescribeContributorInsights"
    assert code == "AccessDeniedException" and message.startswith("User: arn:") and (
        f" is not authorized to perform: {action} on resource: arn:" in message
        and message.endswith(
            f"/index/{_INDEX} because no identity-based policy allows the {action} action")
    ), f"describing the index under a table-only grant answered {code!r}, {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
