"""scan-beside-leading-keys-warned-reads-every-partition-query-only-grant-scan-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scan-beside-leading-keys-warned-reads-every-partition-query-only-grant-scan-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_SCAN_ADVICE = ("The dynamodb:Scan operation returns all items in the table, bypassing the "
                "dynamodb:LeadingKeys restriction. Consider removing dynamodb:Scan.")
_NOT_YET = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
            "UnrecognizedClientException"}


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` from the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be denied, it returned {out!r}")


def _once_iam_settles(call, what: str):
    """Run ``call``, retrying at most ten times with backoff while new IAM state propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} never ran")


def _identity_findings(aa, statements: list) -> list[tuple[str, str, str]]:
    doc = json.dumps({"Version": "2012-10-17", "Statement": statements})
    found = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=doc):
        found += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return found


def _assumed(ctx, iam, sts, role: str, statements: list):
    """A DynamoDB client acting as new role ``role`` whose only inline policy is ``statements``."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="tenant-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="tenant-access"), "NoSuchEntity"))
    session = _once_iam_settles(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName="tenant-a", DurationSeconds=900),
        f"assuming {role}")
    keys = session["Credentials"]
    client = ctx.client("dynamodb", creds={"aws_access_key_id": keys["AccessKeyId"],
                                           "aws_secret_access_key": keys["SecretAccessKey"],
                                           "aws_session_token": keys["SessionToken"]})
    return client, session["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Granting Scan beside a dynamodb:LeadingKeys condition draws Access Analyzer's scan-bypass
    warning, and that Scan reads other tenants' items while their Query is denied; the same grant
    without Scan draws no finding and its Scan is denied.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/specifying-conditions.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-lkscan-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "tenant", "KeyType": "HASH"},
                   {"AttributeName": "doc", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "tenant", "AttributeType": "S"},
                              {"AttributeName": "doc", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    stored = {("acme", "invoice-1"), ("acme", "invoice-2"), ("globex", "payroll-7")}
    for tenant, doc in sorted(stored):
        ddb.put_item(TableName=table, Item={"tenant": {"S": tenant}, "doc": {"S": doc}})

    describe = {"Effect": "Allow", "Action": "dynamodb:DescribeTable", "Resource": table_arn}
    scoped = {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["acme"]}}
    with_scan = [describe, {"Effect": "Allow", "Action": ["dynamodb:Query", "dynamodb:Scan"],
                            "Resource": table_arn, "Condition": scoped}]
    query_only = [describe, {"Effect": "Allow", "Action": ["dynamodb:Query"],
                             "Resource": table_arn, "Condition": scoped}]

    warned = _identity_findings(aa, with_scan)
    assert warned == [("WARNING", "DYNAMODB_SCAN_BYPASSES_LEADING_KEYS", _SCAN_ADVICE)], (
        f"Scan beside a LeadingKeys condition should draw exactly the scan-bypass warning; "
        f"got {warned!r}")
    quiet = _identity_findings(aa, query_only)
    assert quiet == [], f"the Query-only grant drew findings {quiet!r}"

    leaky, leaky_arn = _assumed(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-lks-w-")[:64],
                                with_scan)
    tight, tight_arn = _assumed(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-lks-q-")[:64],
                                query_only)

    def query(client, tenant: str):
        return client.query(TableName=table, KeyConditionExpression="tenant = :t",
                            ExpressionAttributeValues={":t": {"S": tenant}}, ConsistentRead=True)

    own = _once_iam_settles(lambda: query(leaky, "acme"), "the scoped Query")
    assert sorted(i["doc"]["S"] for i in own["Items"]) == ["invoice-1", "invoice-2"], (
        f"the scoped Query should return acme's two items; got {own['Items']!r}")
    other = _refusal(lambda: query(leaky, "globex"))
    assert other == (
        "AccessDeniedException",
        f"User: {leaky_arn} is not authorized to perform: dynamodb:Query on resource: {table_arn} "
        f"because no identity-based policy allows the dynamodb:Query action",
    ), f"a Query outside the LeadingKeys scope should be denied; got {other!r}"

    leaked = leaky.scan(TableName=table, ConsistentRead=True)
    seen = {(i["tenant"]["S"], i["doc"]["S"]) for i in leaked["Items"]}
    assert seen == stored, (
        f"the warned Scan grant should read every tenant's items {sorted(stored)!r}; got "
        f"{sorted(seen)!r}")

    _once_iam_settles(lambda: query(tight, "acme"), "the Query-only role's scoped Query")
    blocked = _refusal(lambda: tight.scan(TableName=table, ConsistentRead=True))
    assert blocked == (
        "AccessDeniedException",
        f"User: {tight_arn} is not authorized to perform: dynamodb:Scan on resource: {table_arn} "
        f"because no identity-based policy allows the dynamodb:Scan action",
    ), f"the Query-only grant should deny Scan; got {blocked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
