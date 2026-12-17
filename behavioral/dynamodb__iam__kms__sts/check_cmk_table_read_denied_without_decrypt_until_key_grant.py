"""cmk-table-read-denied-without-decrypt-until-key-grant."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-table-read-denied-without-decrypt-until-key-grant"
GROUP = "encryption"
SERVICES = ["dynamodb", "iam", "kms", "sts"]

_ROW = {"pk": {"S": "invoice-3"}, "total": {"N": "42"}}
_SESSION = "table-reader"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the read to be refused, but it answered {answer!r}")


def _until_allowed(fn, code, attempts=10):
    """``fn()``, retried with backoff while it raises ``code``: IAM and grant propagation."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _table(ctx, ddb, sse):
    name = ctx.unique_name("sim2real-xsvc-tbl-")

    def drop(name=name):
        try:
            ddb.delete_table(TableName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(drop)
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        SSESpecification=sse,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return name


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetItem on a table under a customer key needs the caller's kms:Decrypt: a reader that can read an
    AWS-owned-key table is refused on the customer-key table, and a key grant to that reader then lets
    the same read through.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/encryption.usagenotes.html
    """
    kms = ctx.client("kms")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    key_arn = kms.create_key(
        Description="sim2real table key for a reader check",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    partition = key_arn.split(":")[1]

    locked = _table(ctx, ddb, {"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": key_arn})
    plain = _table(ctx, ddb, {"Enabled": False})
    arns = []
    for name in (locked, plain):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.put_item(TableName=name, Item=_ROW)
        arns.append(ddb.describe_table(TableName=name)["Table"]["TableArn"])
    sse = ddb.describe_table(TableName=locked)["Table"].get("SSEDescription", {})
    assert (sse.get("SSEType"), sse.get("KMSMasterKeyArn")) == ("KMS", key_arn), (
        f"the customer-key table must report that key; got {sse!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-rdr-")
    trust = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    only_get = {"Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": arns}]}
    iam.put_role_policy(RoleName=role, PolicyName="get-only", PolicyDocument=json.dumps(only_get))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="get-only"), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    issued = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AccessDenied",
    )
    reader = ctx.client("dynamodb", creds={
        "aws_access_key_id": issued["AccessKeyId"],
        "aws_secret_access_key": issued["SecretAccessKey"],
        "aws_session_token": issued["SessionToken"],
    })

    # Control: the reader's GetItem permission works on the table under the AWS owned key.
    seen = _until_allowed(
        lambda: reader.get_item(TableName=plain, Key={"pk": _ROW["pk"]}), "AccessDeniedException")
    assert seen.get("Item") == _ROW, f"the reader must read the AWS-owned-key table; got {seen!r}"

    code, message = _refused(lambda: reader.get_item(TableName=locked, Key={"pk": _ROW["pk"]}))
    # The refusal carries KMS's authorization clause: the action denied and the key it names.
    clause = "is not authorized to perform: "
    denied = message.split(clause, 1)[1].split(" because", 1)[0] if clause in message else message
    assert (code, denied) == ("AccessDeniedException", f"kms:Decrypt on resource: {key_arn}"), (
        f"GetItem without kms:Decrypt on the table key must be refused; got {(code, message)!r}"
    )

    grant_id = kms.create_grant(KeyId=key_arn, GranteePrincipal=role_arn,
                                Operations=["Decrypt"])["GrantId"]
    ctx.on_cleanup(_teardown(lambda: kms.revoke_grant(KeyId=key_arn, GrantId=grant_id),
                             "NotFoundException"))
    listed = kms.list_grants(KeyId=key_arn, GrantId=grant_id)["Grants"]
    assert [(g["GranteePrincipal"], g["Operations"]) for g in listed] == [(role_arn, ["Decrypt"])], (
        f"the key must list the reader's Decrypt grant; got {listed!r}"
    )
    opened = _until_allowed(
        lambda: reader.get_item(TableName=locked, Key={"pk": _ROW["pk"]}), "AccessDeniedException")
    assert opened.get("Item") == _ROW, (
        f"with a Decrypt grant on the key the reader must read the item; got {opened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
