"""select-key-on-put-item-deny-warned-and-ignored-return-values-deny-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-key-on-put-item-deny-warned-and-ignored-return-values-deny-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_WRONG_KEY_DETAILS = (
    "The condition key dynamodb:Select does not apply to the dynamodb:PutItem action. "
    "Use dynamodb:Select with read actions and dynamodb:ReturnValues with write actions."
)
_RETRYABLE_WHILE_PROPAGATING = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
                                "UnrecognizedClientException"}


def _cleanup(delete, *absent_codes: str):
    """Teardown for one resource: only its own absent codes are tolerated, anything else raises."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _go


def _denied(call) -> tuple[str, str]:
    """``(code, message)`` from the error ``call`` raises; a call that succeeds fails the check."""
    try:
        served = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    served.pop("ResponseMetadata", None)
    raise AssertionError(f"the write was expected to be denied but was served: {served!r}")


def _first_use(call, label: str):
    """Retry the first use of a new role while IAM propagates it; ten attempts with backoff."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _RETRYABLE_WHILE_PROPAGATING or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{label}: no attempt ran")


def _validate(aa, statements: list) -> list[tuple[str, str, str]]:
    body = json.dumps({"Version": "2012-10-17", "Statement": statements})
    seen = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=body):
        seen.extend((f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"])
    return seen


def _writer(ctx, iam, sts, role: str, statements: list):
    """Create ``role`` carrying ``statements`` as its one inline policy; a DynamoDB client as it."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="writes",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName="writes"),
                            "NoSuchEntity"))
    assumed = _first_use(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="writer", DurationSeconds=900),
        f"sts:AssumeRole on {role}")
    c = assumed["Credentials"]
    return ctx.client("dynamodb", creds={"aws_access_key_id": c["AccessKeyId"],
                                         "aws_secret_access_key": c["SecretAccessKey"],
                                         "aws_session_token": c["SessionToken"]}), \
        assumed["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A Deny on PutItem keyed on dynamodb:Select draws Access Analyzer's wrong-condition warning and
    DynamoDB ignores it, returning the old item; keyed on dynamodb:ReturnValues the same Deny
    validates clean and refuses the ALL_OLD write without changing the item.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-aawrong-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    original = {"id": {"S": "order-7"}, "status": {"S": "draft"}, "owner_ref": {"S": "acct-17"}}
    ddb.put_item(TableName=table, Item=original)

    grant = {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": arn}
    select_deny = {"Effect": "Deny", "Action": "dynamodb:PutItem", "Resource": arn,
                   "Condition": {"StringEquals": {"dynamodb:Select": "ALL_ATTRIBUTES"}}}
    return_values_deny = {"Effect": "Deny", "Action": "dynamodb:PutItem", "Resource": arn,
                          "Condition": {"StringEquals": {"dynamodb:ReturnValues": "ALL_OLD"}}}

    wrong = _validate(aa, [grant, select_deny])
    assert wrong == [("WARNING", "DYNAMODB_WRONG_CONDITION_FOR_ACTION", _WRONG_KEY_DETAILS)], (
        f"a Select-keyed Deny on PutItem should draw exactly the wrong-condition warning; "
        f"findings were {wrong!r}")
    right = _validate(aa, [grant, return_values_deny])
    assert right == [], f"a ReturnValues-keyed Deny on PutItem drew findings {right!r}"

    ignored, _ = _writer(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-aawrong-s-")[:64],
                         [grant, select_deny])
    enforced, enforced_arn = _writer(ctx, iam, sts,
                                     ctx.unique_name("sim2real-xsvc-aawrong-r-")[:64],
                                     [grant, return_values_deny])

    first = {"id": {"S": "order-7"}, "status": {"S": "placed"}}
    leaked = _first_use(
        lambda: ignored.put_item(TableName=table, Item=first, ReturnValues="ALL_OLD"),
        "ALL_OLD PutItem under the Select-keyed Deny")
    assert leaked.get("Attributes") == original, (
        f"the Select-keyed Deny never applies to PutItem, so ALL_OLD returns the replaced item; "
        f"got {leaked.get('Attributes')!r}")

    second = {"id": {"S": "order-7"}, "status": {"S": "shipped"}}
    plain = _first_use(lambda: enforced.put_item(TableName=table, Item=second),
                       "PutItem without ReturnValues under the ReturnValues-keyed Deny")
    assert "Attributes" not in plain, f"a PutItem with no ReturnValues returned {plain!r}"

    got = _denied(lambda: enforced.put_item(
        TableName=table, Item={"id": {"S": "order-7"}, "status": {"S": "cancelled"}},
        ReturnValues="ALL_OLD"))
    assert got == (
        "AccessDeniedException",
        f"User: {enforced_arn} is not authorized to perform: dynamodb:PutItem on resource: {arn} "
        f"with an explicit deny in an identity-based policy",
    ), f"the ReturnValues-keyed Deny must refuse an ALL_OLD PutItem; got {got!r}"

    stored = ddb.get_item(TableName=table, Key={"id": {"S": "order-7"}}, ConsistentRead=True)
    assert stored.get("Item") == second, (
        f"the refused write must leave the last allowed one in place; read {stored.get('Item')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
