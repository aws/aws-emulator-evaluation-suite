"""iceberg-create-table-by-a-caller-without-s3-put-object-rejected-until-granted."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iceberg-create-table-by-a-caller-without-s3-put-object-rejected-until-granted"
GROUP = "iceberg-metadata-materialisation"
SERVICES = ["glue", "iam", "s3"]

_TAG = {"sim2real": "iceberg-create-without-put-object"}
_COLUMNS = [{"Name": "region_code", "Type": "string"}, {"Name": "visits", "Type": "bigint"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object under the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _retry(fn, codes: tuple[str, ...], attempts: int = 10):
    """``fn()`` retried with backoff while it raises one of ``codes`` (IAM propagation)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _iceberg_table(glue, db: str, name: str, location: str):
    return glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": name,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {"Location": location, "Columns": list(_COLUMNS)},
        },
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    return [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in p.get("Contents", [])]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Glue writes an Iceberg table's first metadata file with the caller's own S3 access, so a caller
    allowed glue:CreateTable but not s3:PutObject is refused and nothing is catalogued or written;
    once s3:PutObject is granted the identical CreateTable succeeds and its metadata file lands.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    bucket = ctx.unique_name("sim2real-xsvc-ice-put-")
    db = ctx.unique_name("sim2real_xsvc_iceput_").replace("-", "_")
    role = ctx.unique_name("sim2real-xsvc-iceput-")
    table = "visits_by_region"
    prefix = f"warehouse/{table}"
    location = f"s3://{bucket}/{prefix}"

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )

    glue.create_database(DatabaseInput={"Name": db}, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    iam.put_role_policy(RoleName=role, PolicyName="catalog", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["glue:GetDatabase", "glue:GetTable", "glue:CreateTable"],
             "Resource": [f"{catalog}:catalog", f"{catalog}:database/{db}",
                          f"{catalog}:table/{db}/*"]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ],
    }))

    creds = _retry(lambda: sts.assume_role(RoleArn=arn, RoleSessionName="iceberg-writer"),
                   ("AccessDenied",))["Credentials"]
    as_role = ctx.client("glue", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    # The role's catalog permissions are in effect before the refusal is graded.
    _retry(lambda: as_role.get_database(Name=db), ("AccessDeniedException",))

    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    code, msg = _refusal(lambda: _iceberg_table(as_role, db, table, location))
    assert (code, msg) == (
        "AccessDeniedException", "Access denied while creating metadata file in s3"
    ), f"CreateTable without s3:PutObject answered {(code, msg)!r}"

    absent = _refusal(lambda: glue.get_table(DatabaseName=db, Name=table))
    assert absent == ("EntityNotFoundException", "Entity Not Found"), (
        f"GetTable of the refused table answered {absent!r}, expected it not to exist"
    )
    written = _keys(s3, bucket, prefix)
    assert written == [], f"the refused create left objects under the location: {written!r}"

    iam.put_role_policy(RoleName=role, PolicyName="write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }))
    _retry(lambda: _iceberg_table(as_role, db, table, location), (code,))

    meta_loc = glue.get_table(DatabaseName=db, Name=table)["Table"]["Parameters"][
        "metadata_location"]
    parsed = urlparse(meta_loc)
    key = parsed.path.lstrip("/")
    assert parsed.netloc == bucket and key.startswith(f"{prefix}/metadata/"), (
        f"metadata_location {meta_loc!r} is not under the table location's metadata/ prefix"
    )
    assert key in _keys(s3, bucket, prefix), f"no object at the metadata location {meta_loc!r}"
    meta = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    fields = [f["name"] for s in meta["schemas"] if s["schema-id"] == meta["current-schema-id"]
              for f in s["fields"]]
    assert fields == ["region_code", "visits"], f"granted create wrote schema fields {fields!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
