"""ml-transform-get-returns-created-members-and-table-schema."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'ml-transform-get-returns-created-members-and-table-schema'
GROUP = 'ml-transforms'
SERVICES = ['glue']

_COLUMNS = [
    {"Name": "person_id", "Type": "string"},
    {"Name": "given_name", "Type": "string"},
    {"Name": "family_name", "Type": "string"},
    {"Name": "postcode", "Type": "string"},
    {"Name": "birth_year", "Type": "int"},
]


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


def _make_role(ctx, iam, bucket: str) -> tuple[str, str]:
    """A role Glue may assume, allowed to read this check's catalog table and bucket."""
    name = ctx.unique_name("sim2real-mlxf-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"the new role's ARN does not name it in this account (length {len(arn)})"
    )
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["glue:GetTable", "glue:GetDatabase"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    # Glue keeps transform working data in its per-Region temporary bucket, which this
    # service-role policy lets the role reach.
    managed = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-input", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-input"), "NoSuchEntity"))
    return name, arn


def _create_transform(glue, request: dict) -> str:
    """CreateMLTransform, retried only while Glue cannot yet assume the new role."""
    for attempt in range(9):
        try:
            return glue.create_ml_transform(**request)["TransformId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # IAM exposes no signal for when a new role and its policies take effect.
            text = err.get("Message", "")
            propagating = ((err["Code"] == "InvalidInputException"
                            and "Unable to assume role" in text)
                           or (err["Code"] == "AccessDeniedException"
                               and "temporary s3 bucket" in text))
            if not propagating or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("depends:aws-managed-policy:AWSGlueServiceRole", "axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """GetMLTransform returns every member CreateMLTransform set, the input table's columns as the
    transform Schema and no MaxCapacity beside the workers; once deleted it is not found.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-mlxf-").lower()
    # S3 refuses a LocationConstraint naming us-east-1; this is not a region pin.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    db = ctx.unique_name("sim2real_mlxf_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "people"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": _COLUMNS,
            "Location": f"s3://{bucket}/{table}/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    _, role_arn = _make_role(ctx, iam, bucket)

    name = ctx.unique_name("sim2real-mlxf-")
    inputs = [{"DatabaseName": db, "TableName": table}]
    find_matches = {"PrimaryKeyColumnName": "person_id", "PrecisionRecallTradeoff": 0.25,
                    "AccuracyCostTradeoff": 0.75, "EnforceProvidedLabels": True}
    encryption = {"MlUserDataEncryption": {"MlUserDataEncryptionMode": "DISABLED"}}
    workers = 3
    request = dict(
        Name=name, Description="matches duplicate people records", InputRecordTables=inputs,
        Parameters={"TransformType": "FIND_MATCHES", "FindMatchesParameters": find_matches},
        Role=role_arn, GlueVersion="3.0", WorkerType="G.1X", NumberOfWorkers=workers,
        Timeout=45, MaxRetries=1, TransformEncryption=encryption, Tags={"sim2real": CHECK},
    )
    transform_id = _create_transform(glue, request)
    ctx.on_cleanup(_teardown(lambda: glue.delete_ml_transform(TransformId=transform_id),
                             "EntityNotFoundException"))
    assert re.fullmatch(r"tfm-[0-9a-f]+", transform_id), (
        f"TransformId has an unexpected shape (length {len(transform_id)})"
    )

    got = glue.get_ml_transform(TransformId=transform_id)
    expected = {
        "TransformId": transform_id, "Name": name, "Description": request["Description"],
        "Role": role_arn, "GlueVersion": "3.0", "WorkerType": "G.1X",
        "NumberOfWorkers": workers, "Timeout": 45, "MaxRetries": 1,
        "TransformEncryption": encryption, "Status": "NOT_READY", "LabelCount": 0,
    }
    for member, value in expected.items():
        assert got.get(member) == value, f"{member} read back as {got.get(member)!r}, set {value!r}"
    tables = [{k: t.get(k) for k in ("DatabaseName", "TableName")}
              for t in got.get("InputRecordTables", [])]
    assert tables == inputs, f"InputRecordTables read back as {tables!r}, set {inputs!r}"
    params = got.get("Parameters", {})
    assert params.get("TransformType") == "FIND_MATCHES", (
        f"TransformType read back as {params.get('TransformType')!r}"
    )
    assert params.get("FindMatchesParameters") == find_matches, (
        f"FindMatchesParameters read back as {params.get('FindMatchesParameters')!r}, "
        f"set {find_matches!r}"
    )
    # A worker-sized transform reports its workers, not a DPU capacity.
    assert "MaxCapacity" not in got, (
        f"a transform sized by {workers} G.1X workers also reports MaxCapacity "
        f"{got.get('MaxCapacity')!r}"
    )
    schema = got.get("Schema", [])
    columns = [{"Name": c["Name"], "DataType": c["Type"]} for c in _COLUMNS]
    assert schema == columns, (
        f"Schema read back as {schema!r}, expected the input table's columns {columns!r}"
    )

    glue.delete_ml_transform(TransformId=transform_id)
    code, msg = _refusal(lambda: glue.get_ml_transform(TransformId=transform_id))
    want = f"Cannot find MLTransform in account {ctx.account} with handle {transform_id}"
    assert (code, msg) == ("EntityNotFoundException", want), (
        f"reading the deleted transform answered {(code, msg)!r}, expected "
        f"EntityNotFoundException with the handle message"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
