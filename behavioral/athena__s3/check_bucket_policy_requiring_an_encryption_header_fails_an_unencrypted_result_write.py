"""bucket-policy-requiring-an-encryption-header-fails-an-unencrypted-result-write."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-requiring-an-encryption-header-fails-an-unencrypted-result-write"
GROUP = "result-encryption"
SERVICES = ["athena", "s3"]

_SQL = "SELECT 'ledger-row' AS label, 6 * 7 AS total"
_TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object Athena wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _execute(athena, workgroup: str, output: str, encryption: dict | None) -> dict:
    """Start the query with the given result location and encryption; return its terminal status."""
    result_config = {"OutputLocation": output}
    if encryption is not None:
        result_config["EncryptionConfiguration"] = encryption
    qid = athena.start_query_execution(
        QueryString=_SQL, WorkGroup=workgroup, ResultConfiguration=result_config
    )["QueryExecutionId"]
    deadline = time.monotonic() + 240
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in _TERMINAL:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {execution['Status']['State']!r} past 240 s")
        time.sleep(1)


def _rows(athena, qid: str) -> list[list[str]]:
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows]


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying PutObject without an SSE header fails a query whose results carry no
    encryption, while SSE_S3 results pass the same policy and land encrypted with AES256.
    """
    s3 = ctx.client("s3")
    athena = ctx.client("athena")

    bucket = ctx.unique_name("sim2real-xsvc-sseheader-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-sseheader-wg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"EnforceWorkGroupConfiguration": False,
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup,
                                                    RecursiveDeleteOption=True))

    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RequireServerSideEncryptionHeader",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"Null": {"s3:x-amz-server-side-encryption": "true"}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    # Positive control first: SSE_S3 results send the header the policy asks for.
    sealed = _execute(athena, workgroup, f"s3://{bucket}/sealed/", {"EncryptionOption": "SSE_S3"})
    assert sealed["Status"]["State"] == "SUCCEEDED", (
        f"an SSE_S3 query under the header policy ended {sealed['Status']!r}")
    sealed_uri = sealed["ResultConfiguration"]["OutputLocation"]
    sealed_key = sealed_uri[len(f"s3://{bucket}/"):]
    assert sealed_key == f"sealed/{sealed['QueryExecutionId']}.csv", (
        f"the SSE_S3 result was reported at {sealed_uri!r}")
    head = s3.head_object(Bucket=bucket, Key=sealed_key)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"the SSE_S3 result object reports encryption {head.get('ServerSideEncryption')!r}")
    assert _rows(athena, sealed["QueryExecutionId"]) == [["label", "total"], ["ledger-row", "42"]], (
        f"the SSE_S3 query returned {_rows(athena, sealed['QueryExecutionId'])!r}")

    # The one break: no EncryptionConfiguration, so Athena writes without the header.
    plain = _execute(athena, workgroup, f"s3://{bucket}/plain/", None)
    status = plain["Status"]
    assert status["State"] == "FAILED", f"an unencrypted result write ended {status!r}"
    error = status.get("AthenaError", {})
    assert (error.get("ErrorCategory"), error.get("ErrorType")) == (2, 1500), (
        f"the refused write reported AthenaError {error!r}")
    reason = status.get("StateChangeReason")
    expected_reason = (
        f"Access denied when writing output to url: s3://{bucket}/plain/"
        f"{plain['QueryExecutionId']}.csv . Please ensure you are allowed to access the S3 bucket. "
        "If specifying an expected bucket owner, confirm the bucket is owned by the expected "
        "account. If you are encrypting query results with KMS key, please ensure you are "
        "allowed to access your KMS key"
    )
    assert reason == expected_reason, f"the refused write gave StateChangeReason {reason!r}"
    leaked = _keys_under(s3, bucket, "plain/")
    assert leaked == [], f"the refused query still left objects {leaked!r}"

    # Restore: without the policy the identical unencrypted query succeeds.
    s3.delete_bucket_policy(Bucket=bucket)
    again = _execute(athena, workgroup, f"s3://{bucket}/plain/", None)
    assert again["Status"]["State"] == "SUCCEEDED", (
        f"the unencrypted query after the policy was removed ended {again['Status']!r}")
    written = _keys_under(s3, bucket, "plain/")
    assert f"plain/{again['QueryExecutionId']}.csv" in written, (
        f"after the policy was removed the prefix held {written!r}")
    assert _rows(athena, again["QueryExecutionId"]) == [["label", "total"], ["ledger-row", "42"]], (
        f"the restored query returned {_rows(athena, again['QueryExecutionId'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
