"""list-executions-rejects-next-token-issued-by-list-tables."""
from __future__ import annotations

import base64
import binascii
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-rejects-next-token-issued-by-list-tables"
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


def _clear_bucket(s3, bucket):
    """Delete what the export wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_export(bdx, arn):
    """Delete the export and wait until GetExport answers not found."""
    bdx.delete_export(ExportArn=arn)
    for _ in range(15):
        try:
            bdx.get_export(ExportArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("GetExport still found the export 30 s after DeleteExport")


def _arn_shape(arn, name):
    """The export ARN with the sent name and every hex digit masked, for a failure message."""
    return re.sub(r"[0-9a-f]", "h", str(arn).replace(name, "<name>"))


def _refused(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"ListExecutions took a ListTables token and answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListExecutions on a live export refuses a NextToken that ListTables issued and still pages,
    with a 400 ValidationException, while the new export lists no execution without a token.
    """
    bdx = ctx.client("bcm-data-exports")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-bdxxt-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {
            # Export ARNs are minted in us-east-1 for every destination Region.
            "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/*"},
            "StringEquals": {"aws:SourceAccount": ctx.account},
        },
    }]}))

    name = ctx.unique_name("sim2real-bdxxt-")
    arn = bdx.create_export(
        Export={
            "Name": name,
            "DataQuery": {"QueryStatement": "SELECT line_item_operation FROM COST_AND_USAGE_REPORT"},
            "DestinationConfigurations": {"S3Destination": {
                "S3Bucket": bucket, "S3Prefix": "history", "S3Region": ctx.region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM", "Format": "TEXT_OR_CSV",
                    "Compression": "GZIP", "Overwrite": "OVERWRITE_REPORT",
                },
            }},
            "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
        },
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_export(bdx, a), "ResourceNotFoundException"))
    # Export ARNs name us-east-1, the service's one Region, whichever Region holds the bucket.
    shape = rf"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/{re.escape(name)}-{_UUID}"
    assert isinstance(arn, str) and re.fullmatch(shape, arn), (
        f"CreateExport returned an ExportArn shaped {_arn_shape(arn, name)!r}"
    )

    tables = bdx.list_tables(MaxResults=1)
    token = tables.get("NextToken")
    assert isinstance(token, str) and 0 < len(token) <= 8192, (
        f"a one-table ListTables page carried NextToken {type(token).__name__} of "
        f"{len(token) if isinstance(token, str) else 0} chars, not a string of 1 to 8192"
    )
    first = [t["TableName"] for t in tables["Tables"]]
    # The token is one ListTables honours: it pages to a table the first page did not hold.
    onward = [t["TableName"] for t in bdx.list_tables(MaxResults=1, NextToken=token)["Tables"]]
    assert len(onward) == 1 and onward != first, (
        f"ListTables paged its own token to {onward!r} after the first page {first!r}"
    )

    # A new export has had no refresh run yet, so it lists no execution and no token; the
    # service's own refresh is the only writer of executions, so no ListExecutions token of
    # its own exists for a positive paging control.
    plain = bdx.list_executions(ExportArn=arn, MaxResults=5)
    assert plain.get("Executions") == [] and "NextToken" not in plain, (
        f"ListExecutions without a token on a new export gave {len(plain.get('Executions') or [])} "
        f"execution(s) and keys {sorted(plain)!r}"
    )

    # The service URL-safe-decodes the token and reads its first two bytes as a signed
    # big-endian wrapping-schema number, which a token of another operation does not match.
    try:
        decoded = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except (binascii.Error, ValueError) as exc:
        raise AssertionError(f"the ListTables token of {len(token)} chars is not URL-safe base64") from exc
    schema = int.from_bytes(decoded[:2], "big", signed=True)
    got = _refused(lambda: bdx.list_executions(ExportArn=arn, MaxResults=5, NextToken=token))
    expected = (
        "ValidationException",
        f"Pagination token exception in operation 'ListExecutions': invalid payload wrapping schema {schema}",
        400,
    )
    assert got == expected, f"a ListTables token sent to ListExecutions gave {got!r}, expected {expected!r}"

    again = bdx.list_executions(ExportArn=arn, MaxResults=5)
    assert again.get("Executions") == [] and "NextToken" not in again, (
        f"after the refusal ListExecutions without a token gave {len(again.get('Executions') or [])} "
        f"execution(s) and keys {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
