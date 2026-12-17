"""return-consumed-capacity-indexes-flagged-invalid-yet-admits-indexes-read-total-read-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "return-consumed-capacity-indexes-flagged-invalid-yet-admits-indexes-read-total-read-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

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
    iam.put_role_policy(RoleName=role, PolicyName="probe-access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="probe-access"), "NoSuchEntity"))
    session = _once_iam_settles(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName="probe", DurationSeconds=900),
        f"assuming {role}")
    keys = session["Credentials"]
    client = ctx.client("dynamodb", creds={"aws_access_key_id": keys["AccessKeyId"],
                                           "aws_secret_access_key": keys["SecretAccessKey"],
                                           "aws_session_token": keys["SessionToken"]})
    return client, session["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Access Analyzer flags a dynamodb:ReturnConsumedCapacity condition naming INDEXES as invalid,
    yet DynamoDB matches it: the grant serves a GetItem sending INDEXES and denies one sending TOTAL.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-rcc-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"sku": {"S": "widget-9"}, "stock": {"N": "14"}})

    describe = {"Effect": "Allow", "Action": "dynamodb:DescribeTable", "Resource": table_arn}

    def metered_read(mode: str) -> list:
        return [describe, {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn,
                           "Condition": {"StringEquals": {"dynamodb:ReturnConsumedCapacity": mode}}}]

    flagged = _identity_findings(aa, metered_read("INDEXES"))
    assert flagged == [(
        "ERROR", "DYNAMODB_INVALID_RETURN_CONSUMED_CAPACITY",
        "The value for dynamodb:ReturnConsumedCapacity is not valid. Update INDEXES to either "
        "TOTAL or NONE.",
    )], f"an INDEXES condition value should draw exactly the invalid-value error; got {flagged!r}"
    clean = _identity_findings(aa, metered_read("TOTAL"))
    assert clean == [], f"a TOTAL condition value drew findings {clean!r}"

    indexes, indexes_arn = _assumed(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-rcc-i-")[:64],
                                    metered_read("INDEXES"))

    def read(mode: str):
        return indexes.get_item(TableName=table, Key={"sku": {"S": "widget-9"}},
                                ConsistentRead=True, ReturnConsumedCapacity=mode)

    served = _once_iam_settles(lambda: read("INDEXES"), "GetItem sending INDEXES")
    assert served["Item"]["stock"] == {"N": "14"}, f"the INDEXES grant read {served.get('Item')!r}"
    used = served["ConsumedCapacity"]
    assert used["TableName"] == table and "Table" in used, (
        f"an INDEXES read should report the table's own capacity breakdown; got {used!r}")

    got = _refusal(lambda: read("TOTAL"))
    assert got == (
        "AccessDeniedException",
        f"User: {indexes_arn} is not authorized to perform: dynamodb:GetItem on resource: "
        f"{table_arn} because no identity-based policy allows the dynamodb:GetItem action",
    ), f"a GetItem sending TOTAL should not match the INDEXES grant; got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
