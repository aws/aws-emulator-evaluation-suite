"""unprefixed-table-arn-flagged-and-its-grant-matches-no-read-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unprefixed-table-arn-flagged-and-its-grant-matches-no-read-denied"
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
    """A table ARN whose prefix is not arn draws Access Analyzer's invalid-prefix error; IAM stores
    the grant, yet it matches no GetItem, while the same grant with the prefix serves the item.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    """
    aa = ctx.client("accessanalyzer")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    table = ctx.unique_name("sim2real-xsvc-arnpfx-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "account_id", "AttributeType": "S"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    row = {"account_id": {"S": "ledger-7"}, "balance": {"N": "42"}}
    ddb.put_item(TableName=table, Item=row)

    # Same six fields, only the leading "arn" replaced.
    unprefixed = "arnx" + table_arn[len("arn"):]
    # DescribeTable in the same document shows when that document is in effect.
    liveness = {"Effect": "Allow", "Action": "dynamodb:DescribeTable", "Resource": table_arn}
    bad_doc = [liveness, {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": unprefixed}]
    good_doc = [liveness, {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]

    flagged = _validate(aa, bad_doc)
    assert flagged == [("ERROR", "INVALID_ARN_PREFIX",
                        "Add the required prefix (arn) to the resource ARN.")], (
        f"an ARN with a wrong prefix should draw exactly the invalid-prefix error; got {flagged!r}")
    clean = _validate(aa, good_doc)
    assert clean == [], f"the prefixed table ARN should validate clean; got {clean!r}"

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]})

    def reader_role(prefix: str, statements: list):
        """A role whose only policy is ``statements``, assumed once that policy is in effect."""
        name = ctx.unique_name(prefix)[:64]
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName="reader",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="reader"), "NoSuchEntity"))
        kept = iam.get_role_policy(RoleName=name, PolicyName="reader")["PolicyDocument"]
        assert [s["Resource"] for s in kept["Statement"]] == [s["Resource"] for s in statements], (
            f"IAM should store the grant as written; got {kept!r}")
        out = _once_iam_settles(
            lambda: sts.assume_role(RoleArn=arn, RoleSessionName="ledger-reader",
                                    DurationSeconds=900),
            "AssumeRole")
        c = out["Credentials"]
        client = ctx.client("dynamodb", creds={"aws_access_key_id": c["AccessKeyId"],
                                               "aws_secret_access_key": c["SecretAccessKey"],
                                               "aws_session_token": c["SessionToken"]})
        _once_iam_settles(lambda: client.describe_table(TableName=table),
                          "DescribeTable as the role")
        return client, out["AssumedRoleUser"]["Arn"]

    def read(client):
        return client.get_item(TableName=table, Key={"account_id": {"S": "ledger-7"}},
                               ConsistentRead=True)

    good_client, _ = reader_role("sim2real-xsvc-arnpfx-g-", good_doc)
    served = _once_iam_settles(lambda: read(good_client), "GetItem under the prefixed grant")
    assert served.get("Item") == row, (
        f"the prefixed grant should serve the item; got {served.get('Item')!r}")

    bad_client, bad_session = reader_role("sim2real-xsvc-arnpfx-b-", bad_doc)
    denied = _refusal(lambda: read(bad_client))
    assert denied == (
        "AccessDeniedException",
        f"User: {bad_session} is not authorized to perform: dynamodb:GetItem on resource: "
        f"{table_arn} because no identity-based policy allows the dynamodb:GetItem action",
    ), f"a grant on an unprefixed ARN must match no GetItem; got {denied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
