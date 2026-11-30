"""attributes-condition-on-put-item-warned-and-put-drops-unlisted-attribute."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attributes-condition-on-put-item-warned-and-put-drops-unlisted-attribute"
GROUP = "attribute-level-access"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_REPLACE_DETAILS = (
    "The dynamodb:PutItem action replaces the entire item, so dynamodb:Attributes cannot restrict "
    "access at the attribute level. That condition only applies to UpdateItem; use "
    "dynamodb:UpdateItem for attribute-level access control."
)
# The same unscoped write grant also lets ReturnValues hand back the whole item.
_RETURN_VALUES_DETAILS = (
    "Restricting dynamodb:Attributes without limiting dynamodb:ReturnValues allows write operations "
    "to return the entire item, which can expose attributes outside the allowed list. We recommend "
    "that you restrict dynamodb:ReturnValues to NONE, UPDATED_OLD, or UPDATED_NEW."
)
_EDITABLE = ["sku", "label"]
_IAM_NOT_READY = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
                  "UnrecognizedClientException"}


def _guarded(remove, *missing: str):
    """Run ``remove`` at teardown; a code outside ``missing`` propagates as a failed delete."""

    def _do() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _do


def _error_of(op) -> tuple[str, str]:
    """``(code, message)`` raised by ``op``; if ``op`` succeeds the check fails naming the answer."""
    try:
        reply = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a denial, but the request succeeded: {reply!r}")


def _once_propagated(op, purpose: str):
    """Bounded retry, with backoff, on the first use of a role IAM may not have propagated yet."""
    wait = 1.0
    for n in range(10):
        try:
            return op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _IAM_NOT_READY or n == 9:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError(f"{purpose}: no attempt was made")


def _issues(aa, statement: dict) -> set[tuple[str, str]]:
    text = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    found = set()
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=text):
        found |= {(f["issueCode"], f["findingType"], f["findingDetails"]) for f in page["findings"]}
    return found


def _as_role(ctx, iam, sts, role: str, statement: dict):
    """A new role holding only ``statement``; returns a DynamoDB client and the session ARN."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="edit",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": [statement]}))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="edit"),
                            "NoSuchEntity"))
    sess = _once_propagated(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName="editor", DurationSeconds=900),
        f"assuming {role}")
    k = sess["Credentials"]
    ddb = ctx.client("dynamodb", creds={"aws_access_key_id": k["AccessKeyId"],
                                        "aws_secret_access_key": k["SecretAccessKey"],
                                        "aws_session_token": k["SessionToken"]})
    return ddb, sess["AssumedRoleUser"]["Arn"]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Access Analyzer warns that dynamodb:Attributes cannot guard PutItem, which replaces the whole
    item: a PutItem naming only allowed attributes erases an unlisted one, while UpdateItem under
    the same condition keeps it and is denied when it names it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-aarepl-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guarded(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    key = {"sku": {"S": "widget"}}
    ddb.put_item(TableName=table, Item={**key, "label": {"S": "v1"}, "unit_cost": {"N": "42"}})

    limit = {"ForAllValues:StringEquals": {"dynamodb:Attributes": _EDITABLE}}
    put_grant = {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": arn,
                 "Condition": limit}
    update_grant = {"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": arn,
                    "Condition": limit}

    put_issues = _issues(aa, put_grant)
    assert put_issues == {
        ("DYNAMODB_REPLACE_OPERATION_WITH_ATTRIBUTES", "WARNING", _REPLACE_DETAILS),
        ("DYNAMODB_ATTRIBUTES_WITHOUT_RETURN_VALUES", "SECURITY_WARNING", _RETURN_VALUES_DETAILS),
    }, (f"an Attributes-limited PutItem grant should draw the replace-operation warning and the "
        f"attributes-without-return-values warning; findings were {sorted(put_issues)!r}")
    update_issues = _issues(aa, update_grant)
    assert update_issues == {
        ("DYNAMODB_ATTRIBUTES_WITHOUT_RETURN_VALUES", "SECURITY_WARNING", _RETURN_VALUES_DETAILS),
    }, (f"the same condition on UpdateItem should draw only the attributes-without-return-values "
        f"warning, not the replace-operation one; findings were {sorted(update_issues)!r}")

    putter, putter_arn = _as_role(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-aarepl-p-")[:64],
                                  put_grant)
    updater, updater_arn = _as_role(ctx, iam, sts,
                                    ctx.unique_name("sim2real-xsvc-aarepl-u-")[:64], update_grant)

    _once_propagated(
        lambda: putter.put_item(TableName=table, Item={**key, "label": {"S": "v2"}}),
        "PutItem of allowed attributes only")
    after_put = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after_put == {**key, "label": {"S": "v2"}}, (
        f"a PutItem replaces the whole item, so the unlisted unit_cost must be gone; "
        f"read {after_put!r}")

    got = _error_of(lambda: putter.put_item(
        TableName=table, Item={**key, "label": {"S": "v3"}, "unit_cost": {"N": "1"}}))
    assert got == (
        "AccessDeniedException",
        f"User: {putter_arn} is not authorized to perform: dynamodb:PutItem on resource: {arn} "
        f"because no identity-based policy allows the dynamodb:PutItem action",
    ), f"a PutItem writing the unlisted attribute must be denied; got {got!r}"
    after_denied_put = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after_denied_put == {**key, "label": {"S": "v2"}}, (
        f"the denied PutItem must leave the item as the allowed PutItem wrote it; "
        f"read {after_denied_put!r}")

    ddb.put_item(TableName=table, Item={**key, "label": {"S": "v2"}, "unit_cost": {"N": "42"}})
    _once_propagated(
        lambda: updater.update_item(TableName=table, Key=key, UpdateExpression="SET label = :l",
                                    ExpressionAttributeValues={":l": {"S": "v4"}}),
        "UpdateItem of an allowed attribute")
    after_update = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert after_update == {**key, "label": {"S": "v4"}, "unit_cost": {"N": "42"}}, (
        f"an UpdateItem of label must leave unit_cost in place; read {after_update!r}")

    got = _error_of(lambda: updater.update_item(
        TableName=table, Key=key, UpdateExpression="REMOVE unit_cost"))
    assert got == (
        "AccessDeniedException",
        f"User: {updater_arn} is not authorized to perform: dynamodb:UpdateItem on resource: {arn} "
        f"because no identity-based policy allows the dynamodb:UpdateItem action",
    ), f"an UpdateItem naming the unlisted attribute must be denied; got {got!r}"
    final = ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get("Item")
    assert final == after_update, f"the denied REMOVE changed the item to {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
