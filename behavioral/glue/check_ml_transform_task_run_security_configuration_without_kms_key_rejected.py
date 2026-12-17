"""ml-transform-task-run-security-configuration-without-kms-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ml-transform-task-run-security-configuration-without-kms-key-rejected'
GROUP = 'ml-transforms'
SERVICES = ['glue']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _delete_until_gone(delete, read, missing: str):
    """Delete, then read until the service answers ``missing``; a failed delete raises."""

    def run_delete() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
        for _ in range(30):
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == missing:
                    return
                raise
            time.sleep(2)
        raise AssertionError("the deleted resource still reads back after 60 seconds")

    return run_delete


def _create_once_role_works(glue, **kwargs) -> str:
    """CreateMLTransform, retried while a new role or its policies have not yet taken effect."""
    for attempt in range(8):
        try:
            return glue.create_ml_transform(**kwargs)["TransformId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # IAM exposes no signal for when a new role and its policies take effect.
            text = err.get("Message", "")
            propagating = ((err["Code"] == "InvalidInputException"
                            and "Unable to assume role" in text)
                           or (err["Code"] == "AccessDeniedException"
                               and ("temporary s3 bucket" in text or "kms:" in text)))
            if not propagating:
                raise
            time.sleep(min(2 ** attempt, 15))
    return glue.create_ml_transform(**kwargs)["TransformId"]


def _transform_ids_named(glue, name: str) -> list[str]:
    """Ids of every transform whose name is ``name``, across all pages."""
    ids, token = [], None
    while True:
        kwargs = {"Filter": {"Name": name}}
        if token:
            kwargs["NextToken"] = token
        page = glue.get_ml_transforms(**kwargs)
        ids += [t["TransformId"] for t in page.get("Transforms", []) if t.get("Name") == name]
        token = page.get("NextToken")
        if not token:
            return ids


@tags("depends:aws-managed-policy:AWSGlueServiceRole", "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMLTransform refuses a task-run security configuration whose S3 encryption names no KMS
    key and makes no transform, yet accepts one whose SSE-KMS encryption names a key and returns its
    name on GetMLTransform.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")

    key_arn = kms.create_key(Description=f"{CHECK} task-run encryption",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
                             "NotFoundException"))

    bucket = ctx.unique_name("sim2real-mlsec-").lower()
    # S3 refuses a LocationConstraint naming us-east-1; this is not a region pin.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    db = ctx.unique_name("sim2real_mlsec_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "listings"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "listing_id", "Type": "string"},
                        {"Name": "title", "Type": "string"},
                        {"Name": "seller", "Type": "string"},
                        {"Name": "price", "Type": "double"}],
            "Location": f"s3://{bucket}/{table}/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-mlsec-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the new role's ARN does not name it in this account (length {len(role_arn)})"
    )
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["glue:GetTable", "glue:GetDatabase"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["kms:DescribeKey", "kms:Encrypt", "kms:Decrypt",
                                     "kms:GenerateDataKey"],
         "Resource": key_arn}]}
    # Glue keeps transform working data in its per-Region temporary bucket, which this
    # service-role policy lets the role reach.
    managed = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=managed)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=managed), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-input", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-input"), "NoSuchEntity"))

    base = dict(
        InputRecordTables=[{"DatabaseName": db, "TableName": table}],
        Parameters={"TransformType": "FIND_MATCHES",
                    "FindMatchesParameters": {"PrimaryKeyColumnName": "listing_id"}},
        Role=role_arn, GlueVersion="3.0", Tags={"sim2real": CHECK},
    )

    sec_name = ctx.unique_name("sim2real-mlsec-cfg-")
    glue.create_security_configuration(Name=sec_name, EncryptionConfiguration={
        "S3Encryption": [{"S3EncryptionMode": "DISABLED"}],
        "CloudWatchEncryption": {"CloudWatchEncryptionMode": "DISABLED"},
        "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "DISABLED"},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_security_configuration(Name=sec_name),
                             "EntityNotFoundException"))
    keyed_name = ctx.unique_name("sim2real-mlsec-kms-")
    glue.create_security_configuration(Name=keyed_name, EncryptionConfiguration={
        "S3Encryption": [{"S3EncryptionMode": "SSE-KMS", "KmsKeyArn": key_arn}],
        "CloudWatchEncryption": {"CloudWatchEncryptionMode": "DISABLED"},
        "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "DISABLED"},
    })
    ctx.on_cleanup(_delete_until_gone(
        lambda: glue.delete_security_configuration(Name=keyed_name),
        lambda: glue.get_security_configuration(Name=keyed_name), "EntityNotFoundException"))
    plain = {"MlUserDataEncryption": {"MlUserDataEncryptionMode": "DISABLED"}}

    control = ctx.unique_name("sim2real-mlsec-ok-")
    control_id = _create_once_role_works(glue, Name=control, TransformEncryption=plain, **base)
    ctx.on_cleanup(_teardown(lambda: glue.delete_ml_transform(TransformId=control_id),
                             "EntityNotFoundException"))
    assert re.fullmatch(r"tfm-[0-9a-f]+", control_id or ""), (
        f"TransformId has an unexpected shape: {control_id!r}"
    )
    got = glue.get_ml_transform(TransformId=control_id)
    assert got.get("TransformEncryption") == plain, (
        f"TransformEncryption read back as {got.get('TransformEncryption')!r}, set {plain!r}"
    )

    keyed = ctx.unique_name("sim2real-mlsec-key-")
    keyed_enc = dict(plain, TaskRunSecurityConfigurationName=keyed_name)
    keyed_id = _create_once_role_works(glue, Name=keyed, TransformEncryption=keyed_enc, **base)
    ctx.on_cleanup(_delete_until_gone(
        lambda: glue.delete_ml_transform(TransformId=keyed_id),
        lambda: glue.get_ml_transform(TransformId=keyed_id), "EntityNotFoundException"))
    got = glue.get_ml_transform(TransformId=keyed_id)
    assert got.get("TransformEncryption") == keyed_enc, (
        f"TransformEncryption read back as {got.get('TransformEncryption')!r}, set {keyed_enc!r}"
    )

    refused = ctx.unique_name("sim2real-mlsec-no-")
    with_config = dict(plain, TaskRunSecurityConfigurationName=sec_name)
    code, msg = _refusal(lambda: glue.create_ml_transform(
        Name=refused, TransformEncryption=with_config, **base))
    assert (code, msg) == (
        "InvalidInputException",
        "SecurityConfiguration does not have a valid key in any S3Encryption",
    ), f"a security configuration with no S3 KMS key answered {(code, msg)!r}"
    leaked = _transform_ids_named(glue, refused)
    for tid in leaked:
        ctx.on_cleanup(_teardown(lambda t=tid: glue.delete_ml_transform(TransformId=t),
                                 "EntityNotFoundException"))
    assert leaked == [], f"the refused create still made {len(leaked)} transform(s)"
    listed = _transform_ids_named(glue, control)
    assert listed == [control_id], (
        f"the name filter found {len(listed)} transform(s) for the control, expected exactly it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
