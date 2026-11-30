"""export-of-stopped-search-job-with-no-matches-completes-empty."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-of-stopped-search-job-with-no-matches-completes-empty"
GROUP = "data-plane"
SERVICES = ["backupsearch"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Exporting a STOPPED search job that matched no items runs to COMPLETED with the requested
    destination, and the Get and the status-filtered List reads agree on it. What an export with
    results writes needs an indexed recovery point, so the bucket's contents are not claimed.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/backup-search.html
    """
    bs = ctx.client("backupsearch")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bks-exp-").lower()
    prefix = "exported/run-1/"
    _make_bucket(ctx, s3, bucket)

    job = bs.start_search_job(
        Name=ctx.unique_name("sim2real-bks-exp-job-"),
        SearchScope={"BackupResourceTypes": ["S3"]},
        Tags={"sim2real": CHECK},
    )
    job_id = job["SearchJobIdentifier"]
    ctx.on_cleanup(lambda jid=job_id: _halt(bs, jid))
    bs.stop_search_job(SearchJobIdentifier=job_id)
    searched = _until(
        lambda: bs.get_search_job(SearchJobIdentifier=job_id),
        lambda r: r["Status"] == "STOPPED",
        lambda r: r["Status"] in ("COMPLETED", "FAILED"),
        "the search job to stop",
    )

    export = bs.start_search_result_export_job(
        SearchJobIdentifier=job_id,
        ExportSpecification={
            "s3ExportSpecification": {"DestinationBucket": bucket, "DestinationPrefix": prefix}
        },
        Tags={"sim2real": CHECK},
    )
    export_id = export["ExportJobIdentifier"]
    ctx.on_cleanup(lambda eid=export_id: _export_settled(bs, eid))

    done = _until(
        lambda: bs.get_search_result_export_job(ExportJobIdentifier=export_id),
        lambda r: r["Status"] == "COMPLETED",
        lambda r: r["Status"] == "FAILED",
        "the export job to complete",
        budget_s=_budget_s(ctx, 600, 60),
        cap_s=600,
    )
    assert done["SearchJobArn"] == job["SearchJobArn"], "the export names another search job"
    spec = done["ExportSpecification"]["s3ExportSpecification"]
    assert spec == {"DestinationBucket": bucket, "DestinationPrefix": prefix}, (
        f"the export's destination differs from the one requested: {spec!r}"
    )

    listed = bs.list_search_result_export_jobs(SearchJobIdentifier=job_id, Status="COMPLETED")
    ids = [e["ExportJobIdentifier"] for e in listed["ExportJobs"]]
    assert ids == [export_id], f"ListSearchResultExportJobs(COMPLETED) for the job listed {ids!r}"

    failed = bs.list_search_result_export_jobs(SearchJobIdentifier=job_id, Status="FAILED")
    assert failed["ExportJobs"] == [], f"a FAILED export is listed: {failed['ExportJobs']!r}"


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _until(read, ok, bad, what, budget_s=120, cap_s=None):
    """Poll until ok; a bad read or the deadline raises with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if ok(last):
            return last
        if bad(last):
            raise AssertionError(f"gave up waiting for {what}; it ended {last!r}")
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(
                    f"timed out waiting for {what}: the run budget ended first; not graded"
                )
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(2)


def _make_bucket(ctx, s3, bucket: str) -> None:
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors")
                if errors:
                    raise AssertionError(f"could not empty {bucket}: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _export_settled(bs, export_id: str) -> None:
    """Wait until the export is no longer RUNNING before its bucket is emptied."""
    _until(
        lambda: bs.get_search_result_export_job(ExportJobIdentifier=export_id),
        lambda r: r["Status"] != "RUNNING",
        lambda r: False,
        "the export job to leave RUNNING",
        budget_s=300,
    )


def _halt(bs, job_id: str) -> None:
    """Stop the job unless it already reached a terminal status."""
    deadline = time.monotonic() + 60
    while True:
        status = bs.get_search_job(SearchJobIdentifier=job_id)["Status"]
        if status in ("COMPLETED", "FAILED", "STOPPED"):
            return
        if status == "RUNNING":
            try:
                bs.stop_search_job(SearchJobIdentifier=job_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"search job still {status} after stopping it")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
