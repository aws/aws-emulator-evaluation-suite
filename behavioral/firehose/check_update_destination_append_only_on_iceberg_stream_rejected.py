"""update-destination-append-only-on-iceberg-stream-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-destination-append-only-on-iceberg-stream-rejected"
GROUP = "iceberg"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _role_not_ready(message: str) -> bool:
    """Firehose's answers while a just-created role, or its inline policy, has not reached it."""
    return ("unable to assume role" in message or "security token included" in message
            or "is not authorized to perform: glue:" in message)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        stale = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                 for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if stale:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": stale, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _drop_stream(fh, name: str) -> None:
    fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            fh.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream {name!r} still present 240 s after delete")


def _iceberg_role(ctx, iam, bucket: str) -> str:
    """A role Firehose assumes for an Iceberg sink: the bucket and the account's Glue catalog."""
    role = ctx.unique_name("sim2real-fhapp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ctx.account}}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    glue_scope = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:GetBucketLocation",
                    "s3:ListBucket", "s3:AbortMultipartUpload",
                    "s3:ListBucketMultipartUploads"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTableVersion",
                    "glue:GetTableVersions", "glue:UpdateTable"],
         "Resource": [f"{glue_scope}:catalog", f"{glue_scope}:database/*",
                      f"{glue_scope}:table/*/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="iceberg-sink",
                        PolicyDocument=json.dumps(access))
    return arn


def _glue_table(ctx, glue, bucket: str) -> tuple[str, str]:
    """A Glue database holding one Iceberg table whose data lives in ``bucket``."""
    db = ctx.unique_name("sim2real_fhapp_db_")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "events"
    glue.create_table(
        DatabaseName=db,
        TableInput={"Name": table, "TableType": "EXTERNAL_TABLE",
                    "StorageDescriptor": {
                        "Columns": [{"Name": "id", "Type": "string"},
                                    {"Name": "amount", "Type": "int"}],
                        "Location": f"s3://{bucket}/warehouse/{table}"}},
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    return db, table


def _created_hints() -> dict:
    return {"SizeInMBs": 1, "IntervalInSeconds": 60}


def _iceberg_stream(ctx, fh, role_arn: str, bucket: str, db: str, table: str, *,
                    append_only: bool) -> str:
    name = ctx.unique_name("sim2real-fhapp-")
    config = {
        "RoleARN": role_arn,
        "AppendOnly": append_only,
        "DestinationTableConfigurationList": [
            {"DestinationDatabaseName": db, "DestinationTableName": table}],
        "CatalogConfiguration": {
            "CatalogARN": f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog"},
        "BufferingHints": _created_hints(),
        "S3Configuration": {"RoleARN": role_arn, "BucketARN": f"arn:aws:s3:::{bucket}",
                            "ErrorOutputPrefix": "errors/"},
    }
    for attempt in range(10):
        try:
            fh.create_delivery_stream(DeliveryStreamName=name, DeliveryStreamType="DirectPut",
                                      IcebergDestinationConfiguration=config, Tags=[_TAG])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A just-created role is not yet assumable by Firehose; nothing else is retried.
            if (err["Code"] != "InvalidArgumentException" or not _role_not_ready(err["Message"])
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _drop_stream(fh, name), "ResourceNotFoundException"))
    return name


def _describe(fh, name: str) -> dict:
    return fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]


def _wait_active(ctx, fh, name: str) -> dict:
    deadline = time.monotonic() + min(300.0, (ctx.time_left() or 900.0) - 90)
    while True:
        desc = _describe(fh, name)
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            return desc
        if desc["DeliveryStreamStatus"] == "CREATING_FAILED":
            raise AssertionError(f"stream {name!r} reached CREATING_FAILED: "
                                 f"{desc.get('FailureDescription', {}).get('Type')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"stream {name!r} still {desc['DeliveryStreamStatus']!r}")
        time.sleep(2)


def _iceberg(desc: dict) -> dict:
    return desc["Destinations"][0]["IcebergDestinationDescription"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AppendOnly is fixed when an Iceberg stream is created: an update that clears it, or omits it,
    is refused and changes nothing, and on a stream created without it an update naming it applies
    its other changes while AppendOnly stays false.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    fh = ctx.client("firehose")

    bucket = ctx.unique_name("sim2real-fhapp-")
    if ctx.region == "us-east-1":  # the one Region whose CreateBucket takes no LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    role_arn = _iceberg_role(ctx, iam, bucket)
    db, table = _glue_table(ctx, ctx.client("glue"), bucket)

    locked = _iceberg_stream(ctx, fh, role_arn, bucket, db, table, append_only=True)
    loose = _iceberg_stream(ctx, fh, role_arn, bucket, db, table, append_only=False)
    created = _wait_active(ctx, fh, locked)
    loose_created = _wait_active(ctx, fh, loose)
    assert _iceberg(created).get("AppendOnly") is True, (
        f"a stream created with AppendOnly=True describes AppendOnly="
        f"{_iceberg(created).get('AppendOnly')!r}")
    assert _iceberg(loose_created).get("AppendOnly") is False, (
        f"a stream created with AppendOnly=False describes AppendOnly="
        f"{_iceberg(loose_created).get('AppendOnly')!r}")
    version = created["VersionId"]
    dest_id = created["Destinations"][0]["DestinationId"]
    wider = {"SizeInMBs": 2, "IntervalInSeconds": 120}
    refused = ("InvalidArgumentException", "AppendOnly field cannot be disabled once set to true.")

    def update(name: str, ver: str, did: str, change: dict):
        return lambda: fh.update_destination(
            DeliveryStreamName=name, CurrentDeliveryStreamVersionId=ver, DestinationId=did,
            IcebergDestinationUpdate=change)

    got = _refusal(update(locked, version, dest_id, {"AppendOnly": False}))
    assert got == refused, f"UpdateDestination with AppendOnly=False answered {got!r}"
    # An Iceberg update that leaves AppendOnly out asks for its default, false, and is refused too.
    got = _refusal(update(locked, version, dest_id, {"BufferingHints": wider}))
    assert got == refused, f"UpdateDestination omitting AppendOnly answered {got!r}"

    after = _describe(fh, locked)
    assert after["VersionId"] == version, (
        f"refused updates moved VersionId from {version!r} to {after['VersionId']!r}")
    assert _iceberg(after).get("AppendOnly") is True, (
        f"refused updates left AppendOnly={_iceberg(after).get('AppendOnly')!r}")
    assert _iceberg(after)["BufferingHints"] == _created_hints(), (
        f"a refused update changed BufferingHints to {_iceberg(after)['BufferingHints']!r}")

    update(locked, version, dest_id, {"AppendOnly": True, "BufferingHints": wider})()
    updated = _wait_active(ctx, fh, locked)
    assert int(updated["VersionId"]) == int(version) + 1, (
        f"the accepted update moved VersionId from {version!r} to {updated['VersionId']!r}")
    assert _iceberg(updated)["BufferingHints"] == wider, (
        f"the accepted update left BufferingHints {_iceberg(updated)['BufferingHints']!r}")
    assert _iceberg(updated).get("AppendOnly") is True, (
        f"the accepted update left AppendOnly={_iceberg(updated).get('AppendOnly')!r}")

    loose_version = loose_created["VersionId"]
    update(loose, loose_version, loose_created["Destinations"][0]["DestinationId"],
           {"AppendOnly": True, "BufferingHints": wider})()
    loose_after = _wait_active(ctx, fh, loose)
    assert int(loose_after["VersionId"]) == int(loose_version) + 1, (
        f"the update moved VersionId from {loose_version!r} to {loose_after['VersionId']!r}")
    assert _iceberg(loose_after)["BufferingHints"] == wider, (
        f"the update left BufferingHints {_iceberg(loose_after)['BufferingHints']!r}")
    assert _iceberg(loose_after).get("AppendOnly") is False, (
        f"UpdateDestination turned AppendOnly on for a stream created without it: "
        f"{_iceberg(loose_after).get('AppendOnly')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
