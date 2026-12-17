"""lambda-service-principal-table-policy-unflagged-but-refused-by-dynamodb-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-service-principal-table-policy-unflagged-but-refused-by-dynamodb-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "dynamodb", "iam", "sts"]

_SETTLING = {"AccessDenied", "AccessDeniedException", "InvalidClientTokenId",
             "UnrecognizedClientException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused; it returned {out!r}")


def _once_iam_settles(call, what: str):
    """Run ``call`` with up to ten backed-off attempts while new IAM state propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} never ran")


def _resource_findings(aa, statements: list) -> list[tuple[str, str]]:
    """``(type, issue code)`` of each finding for a DynamoDB table resource policy, sorted."""
    doc = json.dumps({"Version": "2012-10-17", "Statement": statements})
    found = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="RESOURCE_POLICY", policyDocument=doc,
            validatePolicyResourceType="AWS::DynamoDB::Table"):
        found += [(f["findingType"], f["issueCode"]) for f in page["findings"]]
    return sorted(found)


_NEW_PRINCIPAL = ("ValidationException",
                  "One or more parameter values were invalid: "
                  "Invalid principal in policy document.")


def _put_policy(ddb, arn: str, doc: str) -> dict:
    """PutResourcePolicy, waiting out a policy update still applying or a role not yet visible."""
    pause = 1.0
    for attempt in range(10):
        try:
            return ddb.put_resource_policy(ResourceArn=arn, Policy=doc)
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if (err[0] != "ResourceInUseException" and err != _NEW_PRINCIPAL) or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("PutResourcePolicy never ran")


def _drop_table(ddb, name: str) -> None:
    """DeleteTable, waiting out a resource policy update the table is still applying."""
    pause = 1.0
    for attempt in range(10):
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Access Analyzer passes a table policy granting lambda.amazonaws.com under aws:SourceAccount,
    yet DynamoDB refuses it and keeps serving the account-role grant already in place.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-rpsvc-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    item = {"sku": {"S": "bolt-m6"}, "stock": {"N": "180"}}
    ddb.put_item(TableName=table, Item=item)

    service_grant = {
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "dynamodb:DescribeTable", "Resource": table_arn,
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}
    referer_grant = dict(service_grant,
                         Condition={"StringEquals": {"aws:Referer": "https://example.com"}})
    passed = _resource_findings(aa, [service_grant])
    assert passed == [], (
        f"a source-account-scoped service grant should validate clean; got {passed!r}")
    warned = _resource_findings(aa, [referer_grant])
    assert warned == [("SECURITY_WARNING", "RESTRICT_ACCESS_TO_SERVICE_PRINCIPAL"),
                      ("SECURITY_WARNING", "UNTRUSTWORTHY_CONDITION_KEY")], (
        f"an aws:Referer-scoped service grant should draw the two warnings; got {warned!r}")

    role = ctx.unique_name("sim2real-xsvc-rpsvc-r-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # The role has no identity policy: only the table's policy lets it read.
    role_grant = {"Effect": "Allow", "Principal": {"AWS": role_arn},
                  "Action": "dynamodb:GetItem", "Resource": table_arn}
    control_doc = json.dumps({"Version": "2012-10-17", "Statement": [role_grant]})
    revision = _put_policy(ddb, table_arn, control_doc)["RevisionId"]

    out = _once_iam_settles(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="stock-reader",
                                DurationSeconds=900),
        "AssumeRole")
    c = out["Credentials"]
    as_role = ctx.client("dynamodb", creds={"aws_access_key_id": c["AccessKeyId"],
                                            "aws_secret_access_key": c["SecretAccessKey"],
                                            "aws_session_token": c["SessionToken"]})

    def read():
        return as_role.get_item(TableName=table, Key={"sku": {"S": "bolt-m6"}},
                                ConsistentRead=True)

    served = _once_iam_settles(read, "GetItem through the table policy")
    assert served.get("Item") == item, (
        f"the table policy should serve the role; got {served.get('Item')!r}")

    widened = json.dumps({"Version": "2012-10-17", "Statement": [role_grant, service_grant]})
    refused = _refusal(lambda: _put_policy(ddb, table_arn, widened))
    assert refused == (
        "ValidationException",
        "One or more parameter values were invalid: Invalid policy document: "
        "Policy contains invalid service principal",
    ), f"DynamoDB should refuse lambda.amazonaws.com in a table policy; got {refused!r}"

    kept = ddb.get_resource_policy(ResourceArn=table_arn)
    assert kept["RevisionId"] == revision, (
        "the refused put must leave the policy revision unchanged; it moved")
    assert json.loads(kept["Policy"])["Statement"] == [role_grant], (
        f"the table should keep only the role grant; got {kept['Policy']!r}")
    again = read()
    assert again.get("Item") == item, (
        f"the role grant should still serve after the refusal; got {again.get('Item')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
