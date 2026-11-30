"""invalid-select-value-error-and-query-grant-has-no-effect-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invalid-select-value-error-and-query-grant-has-no-effect-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_BAD_VALUE = "specific_attributes"
_PENDING = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
            "UnrecognizedClientException"}


def _on_teardown(fn, *gone: str):
    """Teardown that accepts only the resource's not-found codes; any other error raises."""

    def _call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _call


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"the query was expected to be denied, it returned {resp!r}")


def _after_iam_settles(fn, doing: str):
    """Retry ``fn`` up to ten times with backoff while a new role or policy is still propagating."""
    gap = 1.0
    for i in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PENDING or i == 9:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 16.0)
    raise AssertionError(f"{doing} was never attempted")


def _check(aa, statements: list) -> list[tuple[str, str, str]]:
    policy = json.dumps({"Version": "2012-10-17", "Statement": statements})
    rows = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=policy):
        rows += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return rows


def _principal(ctx, iam, sts, name: str, statements: list):
    """Role ``name`` whose sole inline policy is ``statements``, assumed; returns its client and ARN."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_on_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="query",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_on_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="query"),
                                "NoSuchEntity"))
    out = _after_iam_settles(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="querier", DurationSeconds=900),
        f"sts:AssumeRole on {name}")
    cr = out["Credentials"]
    return ctx.client("dynamodb", creds={"aws_access_key_id": cr["AccessKeyId"],
                                         "aws_secret_access_key": cr["SecretAccessKey"],
                                         "aws_session_token": cr["SessionToken"]}), \
        out["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A dynamodb:Select value outside DynamoDB's four draws Access Analyzer's invalid-select-value
    error, and such a condition matches no request: the Query it was meant to allow is denied,
    while the same grant with the exact value SPECIFIC_ATTRIBUTES serves it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-aainv-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "tenant", "KeyType": "HASH"},
                   {"AttributeName": "seq", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "tenant", "AttributeType": "S"},
                              {"AttributeName": "seq", "AttributeType": "N"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_on_teardown(lambda: ddb.delete_table(TableName=table),
                                "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    for seq in ("1", "2"):
        ddb.put_item(TableName=table, Item={"tenant": {"S": "t-9"}, "seq": {"N": seq},
                                            "note": {"S": f"entry {seq}"}})

    # A plain DescribeTable grant gives each role a call that proves its policy is in effect.
    probe = {"Effect": "Allow", "Action": "dynamodb:DescribeTable", "Resource": arn}

    def query_grant(value: str) -> dict:
        return {"Effect": "Allow", "Action": "dynamodb:Query", "Resource": arn,
                "Condition": {"StringEquals": {"dynamodb:Select": value}}}

    broken = _check(aa, [probe, query_grant(_BAD_VALUE)])
    assert broken == [(
        "ERROR", "DYNAMODB_INVALID_SELECT_VALUE",
        f"The value for dynamodb:Select is not valid. Update {_BAD_VALUE} to one of ALL_ATTRIBUTES, "
        f"ALL_PROJECTED_ATTRIBUTES, SPECIFIC_ATTRIBUTES, or COUNT.",
    )], f"a lowercase Select value should draw exactly the invalid-select-value error; got {broken!r}"
    valid = _check(aa, [probe, query_grant("SPECIFIC_ATTRIBUTES")])
    assert valid == [], f"the exact value SPECIFIC_ATTRIBUTES drew findings {valid!r}"

    bad_client, bad_arn = _principal(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-aainv-b-")[:64],
                                     [probe, query_grant(_BAD_VALUE)])
    good_client, _ = _principal(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-aainv-g-")[:64],
                                [probe, query_grant("SPECIFIC_ATTRIBUTES")])

    def projected_query(client):
        return client.query(
            TableName=table, KeyConditionExpression="tenant = :t",
            ExpressionAttributeValues={":t": {"S": "t-9"}},
            Select="SPECIFIC_ATTRIBUTES", ProjectionExpression="seq, note", ConsistentRead=True)

    served = _after_iam_settles(lambda: projected_query(good_client),
                                "projected Query under the valid Select grant")
    assert sorted(i["seq"]["N"] for i in served["Items"]) == ["1", "2"], (
        f"the valid grant should serve both entries; Items were {served['Items']!r}")
    assert all(set(i) == {"seq", "note"} for i in served["Items"]), (
        f"the projection should return seq and note only; Items were {served['Items']!r}")

    _after_iam_settles(lambda: bad_client.describe_table(TableName=table),
                       "DescribeTable under the invalid-Select policy")
    got = _rejection(lambda: projected_query(bad_client))
    assert got == (
        "AccessDeniedException",
        f"User: {bad_arn} is not authorized to perform: dynamodb:Query on resource: {arn} "
        f"because no identity-based policy allows the dynamodb:Query action",
    ), f"a Select condition with an invalid value must match no Query; got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
