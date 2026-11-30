"""start-export-non-csv-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-export-non-csv-key-rejected"
GROUP = "validation"
SERVICES = ["mgn", "s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _rejection(fn) -> tuple[str, str]:
    """(code, message) the call is refused with; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the export was expected to be refused but started: {accepted!r}")


def _exports_to(mgn, bucket: str) -> dict:
    """Export tasks writing into ``bucket``, keyed by object key."""
    seen: dict = {}
    for page in mgn.get_paginator("list_exports").paginate(filters={}):
        for task in page["items"]:
            if task.get("s3Bucket") == bucket:
                seen.setdefault(task["s3Key"], []).append(task)
    return seen


def _keys(s3, bucket: str) -> list:
    return sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for obj in page.get("Contents", [])
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "requires:mgn-initialized")
def run(ctx) -> None:
    """StartExport refuses an S3 key that does not end in .csv as a bad request and writes
    nothing, while the same key ending in .csv exports into the bucket.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mgn-key-")

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    task = mgn.start_export(s3Bucket=bucket, s3Key="reports/inventory.csv")["exportTask"]
    while True:
        rows = mgn.list_exports(filters={"exportIDs": [task["exportID"]]})["items"]
        if rows and rows[0]["status"] in ("SUCCEEDED", "FAILED"):
            break
        assert ctx.time_left() > 45, f"the control export never finished: {rows!r}"
        time.sleep(2)
    assert rows[0]["status"] == "SUCCEEDED", f"the control export finished as {rows[0]!r}"

    got = _rejection(lambda: mgn.start_export(s3Bucket=bucket, s3Key="reports/inventory.txt"))
    assert got == ("BadRequestException", "Invalid request body"), (
        f"a .txt export key answered {got!r}"
    )

    keys = _keys(s3, bucket)
    assert keys == ["reports/inventory.csv"], f"the bucket holds {keys!r} after both requests"
    tasks = _exports_to(mgn, bucket)
    assert sorted(tasks) == ["reports/inventory.csv"], (
        f"export tasks into the bucket cover keys {sorted(tasks)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
