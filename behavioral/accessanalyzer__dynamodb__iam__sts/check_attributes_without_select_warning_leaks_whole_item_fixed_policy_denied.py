"""attributes-without-select-warning-leaks-whole-item-fixed-policy-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attributes-without-select-warning-leaks-whole-item-fixed-policy-denied"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_FINDING_DETAILS = (
    "Restricting dynamodb:Attributes without also setting dynamodb:Select to SPECIFIC_ATTRIBUTES "
    "allows all attributes to be returned on read requests that omit a projection expression. "
    "We recommend that you also set dynamodb:Select to SPECIFIC_ATTRIBUTES."
)
_ALLOWED = ["pk", "shown"]
_PROPAGATION_CODES = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
                      "UnrecognizedClientException"}


def _undo(fn, *gone_codes: str):
    """A cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def _run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected an access denial, the call was served: {answer!r}")


def _until_granted(fn, what: str):
    """Call ``fn`` until a freshly created role and its inline policy take effect (IAM propagation)."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATION_CODES or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} never ran")


def _findings(aa, statement: dict) -> list[tuple[str, str, str]]:
    doc = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    out = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=doc):
        out += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return out


def _role_session(ctx, iam, sts, name: str, statement: dict):
    """A role whose only permission is ``statement``, and a DynamoDB client signed as its session."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-grant"),
                         "NoSuchEntity"))
    session = _until_granted(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName="reader", DurationSeconds=900),
        f"assuming role {name}")
    keys = session["Credentials"]
    client = ctx.client("dynamodb", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return client, session["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Access Analyzer warns that an Allow limited by dynamodb:Attributes alone lets a GetItem with no
    projection return the whole item; DynamoDB does exactly that, and adding dynamodb:Select =
    SPECIFIC_ATTRIBUTES, which validates clean, makes the same unprojected GetItem denied.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/specifying-conditions.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-aasel-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    item = {"pk": {"S": "row-1"}, "shown": {"S": "public"}, "private_note": {"S": "private"}}
    ddb.put_item(TableName=table, Item=item)

    attrs_only = {
        "Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn,
        "Condition": {"ForAllValues:StringEquals": {"dynamodb:Attributes": _ALLOWED}},
    }
    with_select = {
        "Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn,
        "Condition": {"ForAllValues:StringEquals": {"dynamodb:Attributes": _ALLOWED},
                      "StringEquals": {"dynamodb:Select": "SPECIFIC_ATTRIBUTES"}},
    }
    warned = _findings(aa, attrs_only)
    assert warned == [("SECURITY_WARNING", "DYNAMODB_ATTRIBUTES_WITHOUT_SELECT", _FINDING_DETAILS)], (
        f"an Attributes-only GetItem grant should draw exactly the attributes-without-select "
        f"security warning; findings were {warned!r}")
    fixed = _findings(aa, with_select)
    assert fixed == [], f"pairing Attributes with Select=SPECIFIC_ATTRIBUTES drew findings {fixed!r}"

    loose, loose_arn = _role_session(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-aasel-a-")[:64],
                                     attrs_only)
    tight, tight_arn = _role_session(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-aasel-s-")[:64],
                                     with_select)
    key = {"pk": {"S": "row-1"}}

    shown = _until_granted(
        lambda: loose.get_item(TableName=table, Key=key, ProjectionExpression="shown",
                               ConsistentRead=True),
        "projected GetItem under the Attributes-only grant")
    assert shown.get("Item") == {"shown": {"S": "public"}}, (
        f"projecting an allowed attribute returned {shown.get('Item')!r}")
    got = _refusal(lambda: loose.get_item(
        TableName=table, Key=key, ProjectionExpression="private_note", ConsistentRead=True))
    assert got == (
        "AccessDeniedException",
        f"User: {loose_arn} is not authorized to perform: dynamodb:GetItem on resource: "
        f"{table_arn} because no identity-based policy allows the dynamodb:GetItem action",
    ), f"naming an attribute outside the allowed list must be denied; got {got!r}"
    whole = loose.get_item(TableName=table, Key=key, ConsistentRead=True)
    assert whole.get("Item") == item, (
        f"an unprojected GetItem under the Attributes-only grant returned {whole.get('Item')!r}; "
        f"the warning says the whole item, the private_note attribute included, comes back")

    narrow = _until_granted(
        lambda: tight.get_item(TableName=table, Key=key, ProjectionExpression="pk, shown",
                               ConsistentRead=True),
        "projected GetItem under the Attributes-and-Select grant")
    assert narrow.get("Item") == {"pk": {"S": "row-1"}, "shown": {"S": "public"}}, (
        f"projecting allowed attributes under the paired grant returned {narrow.get('Item')!r}")
    got = _refusal(lambda: tight.get_item(TableName=table, Key=key, ConsistentRead=True))
    assert got == (
        "AccessDeniedException",
        f"User: {tight_arn} is not authorized to perform: dynamodb:GetItem on resource: "
        f"{table_arn} because no identity-based policy allows the dynamodb:GetItem action",
    ), f"with Select=SPECIFIC_ATTRIBUTES required, an unprojected GetItem must be denied; got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
