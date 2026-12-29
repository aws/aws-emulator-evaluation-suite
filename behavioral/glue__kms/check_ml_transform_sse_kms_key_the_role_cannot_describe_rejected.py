"""ml-transform-sse-kms-key-the-role-cannot-describe-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-transform-sse-kms-key-the-role-cannot-describe-rejected"
GROUP = "kms-permission-chain"
SERVICES = ["glue", "kms"]

_WIDE_COLUMNS = 101
_COLUMN_BOUND_MSG = "Number of columns in schema exceeded the maximum allowed number"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """``(code, message)`` of the refusal ``call`` must raise; an acceptance fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {answer!r}")


def _transforms_named(glue, name):
    found, token = [], None
    while True:
        page = glue.get_ml_transforms(Filter={"Name": name}, **({"NextToken": token} if token else {}))
        found += [t["TransformId"] for t in page.get("Transforms", []) if t.get("Name") == name]
        token = page.get("NextToken")
        if not token:
            return found


def _role_policy(table_arns, key_arn=None):
    statements = [{"Effect": "Allow", "Action": ["glue:GetDatabase", "glue:GetTable"],
                   "Resource": table_arns}]
    if key_arn:
        statements.append({"Effect": "Allow", "Action": "kms:DescribeKey", "Resource": key_arn})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMLTransform with SSE-KMS user-data encryption reads the key as the transform's role:
    a role without kms:DescribeKey is refused with KMS's denial and no transform exists, and once
    the role may describe the key the same request passes the key check to the next validation.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_arn = kms.create_key(Description="sim2real ml transform user data",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
                             "NotFoundException"))
    partition = key_arn.split(":")[1]
    assert re.fullmatch(rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}",
                        key_arn), f"the new key's ARN has an unexpected shape (length {len(key_arn)})"

    database = ctx.unique_name("sim2real_mlkms_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "wide_records"
    columns = [{"Name": f"field_{n:03d}", "Type": "string"} for n in range(_WIDE_COLUMNS)]
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": columns,
            "Location": f"s3://{database.replace('_', '-')}/{table}/",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=table),
                             "EntityNotFoundException"))
    table_arns = [f"arn:{partition}:glue:{ctx.region}:{ctx.account}:{part}"
                  for part in ("catalog", f"database/{database}", f"table/{database}/{table}")]

    role = ctx.unique_name("sim2real-mlkms-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the role's ARN does not name it in this account (length {len(role_arn)})"
    )
    iam.put_role_policy(RoleName=role, PolicyName="read-catalog",
                        PolicyDocument=_role_policy(table_arns))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-catalog"),
                             "NoSuchEntity"))

    encrypted = {"MlUserDataEncryption": {"MlUserDataEncryptionMode": "SSE-KMS", "KmsKeyId": key_arn}}
    plain = {"MlUserDataEncryption": {"MlUserDataEncryptionMode": "DISABLED"}}
    name = ctx.unique_name("sim2real-mlkms-tf-")

    def create(encryption):
        return lambda: glue.create_ml_transform(
            Name=name, Role=role_arn, GlueVersion="4.0", MaxCapacity=2.0,
            InputRecordTables=[{"DatabaseName": database, "TableName": table}],
            Parameters={"TransformType": "FIND_MATCHES",
                        "FindMatchesParameters": {"PrimaryKeyColumnName": "field_000"}},
            TransformEncryption=encryption, Tags={"sim2real": CHECK})

    def attempt(encryption):
        # A new role is refused as unassumable until IAM propagates it to Glue; retry that only.
        got = _refused(create(encryption))
        for wait in (2, 4, 8, 8, 8, 8, 8, 8):
            if got != ("InvalidInputException", f"Unable to assume role for arn: {role_arn}"):
                break
            time.sleep(wait)
            got = _refused(create(encryption))
        return got

    # A target that wrongly accepts a create leaves a transform under this name; delete it.
    ctx.on_cleanup(lambda: [_teardown(lambda t=t: glue.delete_ml_transform(TransformId=t),
                                      "EntityNotFoundException")()
                            for t in _transforms_named(glue, name)])

    control = attempt(plain)
    assert control == ("InvalidInputException", _COLUMN_BOUND_MSG), (
        f"the unencrypted twin should stop at the column bound, got {control!r}"
    )

    code, msg = attempt(encrypted)
    prefix = f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{role}/glue-"
    middle = (f" is not authorized to perform: kms:DescribeKey on resource: {key_arn} because no"
              " identity-based policy allows the kms:DescribeKey action (Service: AWSKMS; Status Code:"
              " 400; Error Code: AccessDeniedException; Request ID: ")
    suffix = "; Proxy: null)"
    assert code == "AccessDeniedException", f"expected AccessDeniedException, got {(code, msg)!r}"
    assert msg.startswith(prefix) and msg.endswith(suffix), f"unexpected denial wording: {msg!r}"
    assert re.fullmatch(re.escape(prefix) + r"[0-9a-f-]{36}" + re.escape(middle) + r"[0-9a-f-]{36}"
                        + re.escape(suffix), msg), f"the denial does not name the role and key: {msg!r}"
    leaked = _transforms_named(glue, name)
    assert leaked == [], f"the refused create still made {len(leaked)} transform(s)"

    iam.put_role_policy(RoleName=role, PolicyName="read-catalog",
                        PolicyDocument=_role_policy(table_arns, key_arn))
    after = None
    for wait in (2, 4, 8, 8, 8, 8, 8, 8, 8, 8):
        after = attempt(encrypted)
        if after[0] != "AccessDeniedException":
            break
        time.sleep(wait)
    assert after == ("InvalidInputException", _COLUMN_BOUND_MSG), (
        f"with kms:DescribeKey granted the request should pass the key check, got {after!r}"
    )
    leaked = _transforms_named(glue, name)
    assert leaked == [], f"a refused create made {len(leaked)} transform(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
