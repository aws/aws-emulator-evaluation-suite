"""ml-transform-kms-key-id-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-transform-kms-key-id-that-does-not-exist-rejected"
GROUP = "kms-key-resolution"
SERVICES = ["glue", "kms"]

_NO_SUCH_KEY_MSG = "KmsKeyId does not exist or user does not have access to it."
_PAST_KEY_MSG = "Number of columns in schema exceeded the maximum allowed number"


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


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; success is reported as a failure."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _ids_by_name(glue, name):
    ids, token = [], None
    while True:
        kwargs = {"Filter": {"Name": name}}
        if token:
            kwargs["NextToken"] = token
        page = glue.get_ml_transforms(**kwargs)
        ids.extend(t["TransformId"] for t in page.get("Transforms", []) if t.get("Name") == name)
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMLTransform resolves an SSE-KMS KmsKeyId through KMS: a well-formed key ARN in this
    account and Region that names no key, and a value that is no key id at all, are refused with
    InvalidInputException and create nothing, while the twin naming the check's own key passes.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key = kms.create_key(Description="sim2real transform key resolution",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key["Arn"], PendingWindowInDays=7),
                             "NotFoundException"))
    key_arn = key["Arn"]
    partition = key_arn.split(":")[1]
    assert key_arn == f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{key['KeyId']}", (
        f"the key ARN does not end in its KeyId (length {len(key_arn)})"
    )
    absent_arn = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"
    probe = _refusal(lambda: kms.describe_key(KeyId=absent_arn))
    assert probe == ("NotFoundException", f"Key '{absent_arn}' does not exist"), (
        f"the made-up key ARN should name no key in KMS, got {probe!r}"
    )

    catalog_db = ctx.unique_name("sim2real_mlkey_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": catalog_db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=catalog_db), "EntityNotFoundException"))
    table = "customer_rows"
    glue.create_table(DatabaseName=catalog_db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            # One column past the transform schema bound, so a request that clears the key
            # check stops at that bound and nothing is created.
            "Columns": [{"Name": f"attr{i}", "Type": "string"} for i in range(101)],
            "Location": f"s3://{catalog_db.replace('_', '-')}/{table}/",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=catalog_db, Name=table),
                             "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-mlkey-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"the role ARN has an unexpected shape (length {len(role_arn)})"
    )
    iam.put_role_policy(RoleName=role, PolicyName="catalog-and-key", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["glue:GetDatabase", "glue:GetTable"], "Resource": "*"},
            {"Effect": "Allow", "Action": "kms:DescribeKey", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="catalog-and-key"), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-mlkey-tf-")
    ctx.on_cleanup(lambda: [_teardown(lambda t=t: glue.delete_ml_transform(TransformId=t),
                                      "EntityNotFoundException")()
                            for t in _ids_by_name(glue, name)])

    def create_with(key_id):
        def call():
            return glue.create_ml_transform(
                Name=name, Role=role_arn, GlueVersion="4.0", MaxCapacity=2.0,
                InputRecordTables=[{"DatabaseName": catalog_db, "TableName": table}],
                Parameters={"TransformType": "FIND_MATCHES",
                            "FindMatchesParameters": {"PrimaryKeyColumnName": "attr0"}},
                TransformEncryption={"MlUserDataEncryption": {
                    "MlUserDataEncryptionMode": "SSE-KMS", "KmsKeyId": key_id}},
                Tags={"sim2real": CHECK})
        got = _refusal(call)
        # The role and its policy reach Glue only after IAM propagates them.
        for pause in (2, 4, 8, 8, 8, 8, 8, 8, 8, 8):
            if got[0] != "AccessDeniedException" and got != (
                    "InvalidInputException", f"Unable to assume role for arn: {role_arn}"):
                break
            time.sleep(pause)
            got = _refusal(call)
        return got

    control = create_with(key_arn)
    assert control == ("InvalidInputException", _PAST_KEY_MSG), (
        f"the request naming the check's own key should clear the key check, got {control!r}"
    )

    missing = create_with(absent_arn)
    assert missing == ("InvalidInputException", _NO_SUCH_KEY_MSG), (
        f"a key ARN naming no key answered {missing!r}"
    )
    malformed = create_with(f"sim2real-not-a-key-{uuid.uuid4().hex[:8]}")
    assert malformed == ("InvalidInputException", _NO_SUCH_KEY_MSG), (
        f"a KmsKeyId that is no key identifier answered {malformed!r}"
    )
    made = _ids_by_name(glue, name)
    assert made == [], f"the refused creates still made {len(made)} transform(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
