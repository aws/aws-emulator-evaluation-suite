"""wildcard-leading-keys-condition-flagged-redundant-and-grants-every-partition-narrowed-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-leading-keys-condition-flagged-redundant-and-grants-every-partition-narrowed-denied"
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


def _validate(aa, statements: list) -> list[tuple[str, str, str]]:
    doc = json.dumps({"Version": "2012-10-17", "Statement": statements})
    found = []
    for page in aa.get_paginator("validate_policy").paginate(
            policyType="IDENTITY_POLICY", policyDocument=doc):
        found += [(f["findingType"], f["issueCode"], f["findingDetails"])
                  for f in page["findings"]]
    return found


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A ForAllValues:StringLike dynamodb:LeadingKeys of "*" draws Access Analyzer's redundant-key
    suggestion and indeed limits nothing: it serves every partition, where a tenant pattern denies.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/specifying-conditions.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-lkwild-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "tenant", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "tenant", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    rows = {t: {"tenant": {"S": t}, "plan": {"S": f"plan of {t}"}}
            for t in ("north#001", "south#002")}
    for item in rows.values():
        ddb.put_item(TableName=table, Item=item)

    liveness = {"Effect": "Allow", "Action": "dynamodb:DescribeTable", "Resource": table_arn}

    def keyed_grant(patterns: list) -> list:
        return [liveness, {
            "Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn,
            "Condition": {"ForAllValues:StringLike": {"dynamodb:LeadingKeys": patterns}}}]

    wildcard_doc = keyed_grant(["*"])
    narrow_doc = keyed_grant(["north#*"])
    flagged = _validate(aa, wildcard_doc)
    assert flagged == [(
        "SUGGESTION", "REDUNDANT_KEY_DUE_TO_WILDCARD_IN_CONDITION",
        "The key dynamodb:LeadingKeys in the condition block of StringLike is redundant because "
        "it is always matched. Remove this key to simplify the condition.",
    )], f"a lone '*' pattern should draw exactly the redundant-key suggestion; got {flagged!r}"
    narrow_findings = _validate(aa, narrow_doc)
    assert narrow_findings == [], (
        f"a tenant prefix pattern should validate clean; got {narrow_findings!r}")

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})

    def tenant_role(prefix: str, statements: list):
        """A role whose only policy is ``statements``, assumed once that policy is in effect."""
        name = ctx.unique_name(prefix)[:64]
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="tenant-read",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="tenant-read"),
            "NoSuchEntity"))
        out = _once_iam_settles(
            lambda: sts.assume_role(RoleArn=arn, RoleSessionName="tenant-app",
                                    DurationSeconds=900),
            "AssumeRole")
        c = out["Credentials"]
        client = ctx.client("dynamodb", creds={"aws_access_key_id": c["AccessKeyId"],
                                               "aws_secret_access_key": c["SecretAccessKey"],
                                               "aws_session_token": c["SessionToken"]})
        _once_iam_settles(lambda: client.describe_table(TableName=table),
                          "DescribeTable as the role")
        return client, out["AssumedRoleUser"]["Arn"]

    def read(client, tenant: str):
        return client.get_item(TableName=table, Key={"tenant": {"S": tenant}},
                               ConsistentRead=True)

    wide, _ = tenant_role("sim2real-xsvc-lkwild-w-", wildcard_doc)
    for tenant, item in rows.items():
        got = _once_iam_settles(lambda t=tenant: read(wide, t), f"GetItem {tenant} as the role")
        assert got.get("Item") == item, (
            f"the '*' pattern should serve partition {tenant!r}; got {got.get('Item')!r}")

    narrow, narrow_session = tenant_role("sim2real-xsvc-lkwild-n-", narrow_doc)
    own = _once_iam_settles(lambda: read(narrow, "north#001"), "GetItem north#001 as the role")
    assert own.get("Item") == rows["north#001"], (
        f"the tenant pattern should serve its own partition; got {own.get('Item')!r}")
    denied = _refusal(lambda: read(narrow, "south#002"))
    assert denied == (
        "AccessDeniedException",
        f"User: {narrow_session} is not authorized to perform: dynamodb:GetItem on resource: "
        f"{table_arn} because no identity-based policy allows the dynamodb:GetItem action",
    ), f"the tenant pattern must not reach another partition; got {denied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
