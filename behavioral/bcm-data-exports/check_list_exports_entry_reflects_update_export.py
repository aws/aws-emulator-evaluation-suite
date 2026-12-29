"""list-exports-entry-reflects-update-export."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-exports-entry-reflects-update-export"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that raises unless the failure is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wipe(s3, bucket):
    """Remove the bucket's objects, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _retire(bdx, arn):
    """Delete the export, then poll GetExport until it answers not found."""
    bdx.delete_export(ExportArn=arn)
    for _ in range(15):
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetExport still answered 30 s after DeleteExport")


def _definition(ctx, name, bucket, column, note):
    return {
        "Name": name,
        "Description": note,
        "DataQuery": {
            "QueryStatement": f"SELECT {column} FROM COST_AND_USAGE_REPORT",
            # An update of a COST_AND_USAGE_REPORT export must restate its table configuration.
            "TableConfigurations": {"COST_AND_USAGE_REPORT": {"TIME_GRANULARITY": "MONTHLY"}},
        },
        "DestinationConfigurations": {"S3Destination": {
            "S3Bucket": bucket, "S3Prefix": "revisions", "S3Region": ctx.region,
            "S3OutputConfigurations": {
                "OutputType": "CUSTOM", "Format": "TEXT_OR_CSV",
                "Compression": "GZIP", "Overwrite": "OVERWRITE_REPORT",
            },
        }},
        "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
    }


def _listed(bdx, arn):
    """The ListExports entry for ``arn`` over every page, or None when no page holds it."""
    token = None
    for _ in range(30):
        req = {"MaxResults": 20}
        if token:
            req["NextToken"] = token
        page = bdx.list_exports(**req)
        for entry in page["Exports"]:
            if entry["ExportArn"] == arn:
                return entry
        token = page.get("NextToken")
        if not token:
            return None
        time.sleep(0.6)  # fixed-wait: rate limit, ListExports allows two requests a second
    raise AssertionError("ListExports kept handing out tokens past 30 pages")


def _listed_until(bdx, arn, test, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        entry = _listed(bdx, arn)
        if entry is not None and test(entry):
            return entry
        if time.monotonic() > deadline:
            shown = None if entry is None else entry["ExportStatus"]
            raise AssertionError(f"{what}; the last listed status was {shown!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After UpdateExport, the export's ListExports entry keeps its ARN, name and CreatedAt and
    advances LastUpdatedAt, while GetExport serves the replacement query.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxup-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _wipe(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {
            # Export ARNs name us-east-1 whichever Region holds the bucket.
            "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/*"},
            "StringEquals": {"aws:SourceAccount": ctx.account},
        },
    }]}))

    name = ctx.unique_name("sim2real-bdxup-")
    arn = bdx.create_export(
        Export=_definition(ctx, name, bucket, "line_item_usage_account_id", "first revision"),
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _retire(bdx, a), "ResourceNotFoundException"))
    # Export ARNs name us-east-1, the service's one Region, and end in the sent name and a UUID.
    shape = rf"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/{re.escape(name)}-{_UUID}"
    assert isinstance(arn, str) and re.fullmatch(shape, arn), (
        "CreateExport returned an ExportArn shaped "
        f"{re.sub(r'[0-9a-f]', 'h', str(arn).replace(name, '<name>'))!r}"
    )

    before = _listed_until(bdx, arn, lambda e: True, "the new export was never listed")
    assert before["ExportName"] == name, f"the listed name was {before['ExportName']!r}, not {name!r}"
    created = before["ExportStatus"]["CreatedAt"]
    first_update = before["ExportStatus"]["LastUpdatedAt"]

    # fixed-wait: export timestamps may carry whole seconds, so let the clock pass one
    time.sleep(1.5)
    bdx.update_export(
        ExportArn=arn,
        Export=_definition(ctx, name, bucket, "line_item_line_item_type", "second revision"),
    )

    after = _listed_until(
        bdx, arn, lambda e: e["ExportStatus"]["LastUpdatedAt"] > first_update,
        "the listed LastUpdatedAt never advanced past its value before UpdateExport",
    )
    assert after["ExportName"] == name, f"after the update the listed name was {after['ExportName']!r}"
    assert after["ExportStatus"]["CreatedAt"] == created, (
        f"UpdateExport moved the listed CreatedAt from {created!r} to {after['ExportStatus']['CreatedAt']!r}"
    )
    assert after["ExportStatus"]["StatusCode"] == "HEALTHY", (
        f"the updated export listed as {after['ExportStatus']['StatusCode']!r}"
    )

    served = bdx.get_export(ExportArn=arn)["Export"]
    query = served["DataQuery"]["QueryStatement"]
    assert query == "SELECT line_item_line_item_type FROM COST_AND_USAGE_REPORT", (
        f"GetExport served the query {query!r} after the update"
    )
    assert served["Description"] == "second revision", (
        f"GetExport served the description {served['Description']!r} after the update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
