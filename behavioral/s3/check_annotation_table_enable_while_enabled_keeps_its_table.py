"""annotation-table-enable-while-enabled-keeps-its-table."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "annotation-table-enable-while-enabled-keeps-its-table"
GROUP = "metadata-tables"
SERVICES = ["s3", "s3tables"]

_TABLE_WAIT_S = 300.0


def _config(s3, bucket: str) -> dict:
    reply = s3.get_bucket_metadata_configuration(Bucket=bucket)
    return reply["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"]


def _span(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 120.0))


def _until(read, ready, label: str, budget_s: float):
    """Re-read until ``ready(value)``; raise naming ``label`` once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _table_ready(part: dict) -> bool:
    status = (part or {}).get("TableStatus")
    assert status != "FAILED", f"a metadata table failed: {part!r}"
    return status == "ACTIVE"


def _table_created(part: dict) -> bool:
    """The table exists: past CREATING, whether it is still backfilling or already ACTIVE."""
    part = part or {}
    status = part.get("TableStatus")
    assert status != "FAILED", f"a metadata table failed: {part!r}"
    return bool(part.get("TableArn")) and status in ("BACKFILLING", "ACTIVE")


def _assert_table_arn(ctx, arn: str, label: str) -> None:
    """A metadata table ARN names a table in a table bucket of this account and Region."""
    shape = rf"arn:aws[a-z-]*:s3tables:{re.escape(ctx.region)}:{re.escape(ctx.account)}:bucket/[^/]+/table/[^/]+"
    assert re.fullmatch(shape, arn or ""), (
        f"the {label} table ARN is not an S3 Tables table ARN of this account and Region "
        f"({len(arn or '')} characters)"
    )


def _annotation_role(ctx, iam, bucket: str) -> str:
    """A role only the S3 metadata service may assume, for this bucket, reading its annotations."""
    name = ctx.unique_name("sim2real-annrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "metadata.s3.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObjectAnnotation", "s3:GetObjectVersionAnnotation"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketVersions"],
         "Resource": f"arn:aws:s3:::{bucket}"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="read-annotations", PolicyDocument=json.dumps(grants))
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="read-annotations")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _first_enable(s3, bucket: str, role_arn: str, budget_s: float) -> None:
    """Enable the annotation table, waiting out the new role becoming assumable."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            s3.update_bucket_metadata_annotation_table_configuration(
                Bucket=bucket,
                AnnotationTableConfiguration={"ConfigurationState": "ENABLED", "Role": role_arn})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("enabling the annotation table was refused on every one of 10 attempts")


def _delete_configuration(ctx, s3, bucket: str) -> None:
    """Delete the metadata configuration once no table is CREATING, then wait until it is gone."""
    deadline = time.monotonic() + _span(ctx, 180.0)
    try:
        while True:
            current = _config(s3, bucket)
            parts = (current.get("JournalTableConfigurationResult") or {},
                     current.get("AnnotationTableConfigurationResult") or {})
            if all(p.get("TableStatus") != "CREATING" for p in parts):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"a metadata table stayed CREATING: {parts!r}")
            time.sleep(2)
        s3.delete_bucket_metadata_configuration(Bucket=bucket)
        deadline = time.monotonic() + _span(ctx, 180.0)
        while True:
            _config(s3, bucket)
            if time.monotonic() > deadline:
                raise AssertionError("the metadata configuration was still readable after its delete")
            time.sleep(2)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("MetadataConfigurationNotFound", "NoSuchBucket"):
            raise


def _delete_namespace(tables, table_bucket: str, namespace: str) -> None:
    """The managed tables and their namespace outlive the configuration, so remove them too."""
    try:
        names = [t["name"] for page in tables.get_paginator("list_tables").paginate(
            tableBucketARN=table_bucket, namespace=namespace) for t in page["tables"]]
        for name in names:
            tables.delete_table(tableBucketARN=table_bucket, namespace=namespace, name=name)
        tables.delete_namespace(tableBucketARN=table_bucket, namespace=namespace)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _delete_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _table_names(tables, table_bucket: str, namespace: str) -> dict:
    """``{name: tableARN}`` of every table S3 Tables lists in the bucket's namespace."""
    return {t["name"]: t["tableARN"] for page in tables.get_paginator("list_tables").paginate(
        tableBucketARN=table_bucket, namespace=namespace) for t in page["tables"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Enabling a bucket's annotation table again while it is ENABLED is accepted and creates no
    second table: the same table and role stay in place, and the table can then be disabled.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_UpdateBucketMetadataAnnotationTableConfiguration.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    tables = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-annreen-")

    role_arn = _annotation_role(ctx, iam, bucket)
    params = {"Bucket": bucket}
    # A bucket outside us-east-1 is created with its Region as the location constraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.create_bucket_metadata_configuration(Bucket=bucket, MetadataConfiguration={
        "JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}}})
    where = _config(s3, bucket)["DestinationResult"]
    table_bucket, namespace = where["TableBucketArn"], where["TableNamespace"]
    ctx.on_cleanup(lambda: _delete_namespace(tables, table_bucket, namespace))
    ctx.on_cleanup(lambda: _delete_configuration(ctx, s3, bucket))

    # The annotation table cannot be changed until the journal table is ACTIVE.
    journal = _until(lambda: _config(s3, bucket).get("JournalTableConfigurationResult"),
                     _table_ready, "journal table ACTIVE", _span(ctx, 240.0))
    _first_enable(s3, bucket, role_arn, _span(ctx, 180.0))
    live = _until(lambda: _config(s3, bucket).get("AnnotationTableConfigurationResult"),
                  _table_created, "annotation table created", _span(ctx, _TABLE_WAIT_S))
    assert live["ConfigurationState"] == "ENABLED", (
        f"after the enable the annotation state is {live.get('ConfigurationState')!r}, expected 'ENABLED'"
    )
    role_matches = live.get("Role") == role_arn
    assert role_matches, f"the annotation entry should name the role it was enabled with, matches={role_matches}"
    _assert_table_arn(ctx, journal.get("TableArn"), "journal")
    _assert_table_arn(ctx, live.get("TableArn"), "annotation")
    assert journal["TableName"] != live["TableName"], (
        f"the journal and annotation tables share the name {live['TableName']!r}"
    )
    assert journal["TableArn"] != live["TableArn"], "the journal and annotation tables share one ARN"

    # Both tables are listed in the bucket's namespace before the enable is repeated.
    expected = {journal["TableName"]: journal["TableArn"], live["TableName"]: live["TableArn"]}
    _until(lambda: _table_names(tables, table_bucket, namespace),
           lambda names: names == expected, "journal and annotation tables listed",
           _span(ctx, 60.0))

    s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket,
        AnnotationTableConfiguration={"ConfigurationState": "ENABLED", "Role": role_arn})

    # Every read over several seconds names the same annotation table and role, and the
    # namespace holds exactly the journal and annotation tables.
    keys = ("ConfigurationState", "TableName", "TableArn", "Role")
    first = {k: live.get(k) for k in keys}
    for read in range(5):
        if read:
            time.sleep(2)
        again = _config(s3, bucket)["AnnotationTableConfigurationResult"]
        kept = {k: again.get(k) for k in keys}
        changed = sorted(k for k in keys if kept[k] != first[k])
        assert not changed, (
            f"read {read + 1} after the repeated enable: annotation fields {changed} changed; state "
            f"{first['ConfigurationState']!r} -> {kept['ConfigurationState']!r}, table name "
            f"{first['TableName']!r} -> {kept['TableName']!r}"
        )
        assert again.get("TableStatus") in ("BACKFILLING", "ACTIVE"), (
            f"read {read + 1}: the repeated enable moved the annotation table to "
            f"{again.get('TableStatus')!r}, expected BACKFILLING or ACTIVE"
        )
        listed = _table_names(tables, table_bucket, namespace)
        assert sorted(listed) == sorted(expected), (
            f"read {read + 1}: the namespace holds tables {sorted(listed)!r}, "
            f"expected only {sorted(expected)!r}"
        )
        same_arns = all(listed[name] == arn for name, arn in expected.items())
        assert same_arns, f"read {read + 1}: S3 Tables lists other table ARNs than the configuration names"

    # The enabled table may still be disabled afterwards.
    s3.update_bucket_metadata_annotation_table_configuration(
        Bucket=bucket, AnnotationTableConfiguration={"ConfigurationState": "DISABLED"})
    off = _until(lambda: _config(s3, bucket).get("AnnotationTableConfigurationResult") or {},
                 lambda part: part.get("ConfigurationState") == "DISABLED",
                 "annotation table DISABLED", _span(ctx, 120.0))
    assert off["ConfigurationState"] == "DISABLED", f"after the disable the annotation entry is {off!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
