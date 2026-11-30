"""export-job-start-tags-and-completed-status-filter."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "export-job-start-tags-and-completed-status-filter"
GROUP = "lifecycle"
SERVICES = ["backupsearch"]


def _make_bucket(ctx, s3, name: str) -> None:
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def remove() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(remove)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _wait_for(read, done, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _search_job_stopped_at_start(ctx, bs) -> dict:
    """Start a search job of this check and stop it at once; retry if it already ended FAILED."""
    for _ in range(3):
        started = bs.start_search_job(
            Name=ctx.unique_name("sim2real-behav-bks-tagexp-"),
            SearchScope={"BackupResourceTypes": ["S3"]},
            Tags={"sim2real": CHECK},
        )
        job_id = started["SearchJobIdentifier"]
        try:
            bs.stop_search_job(SearchJobIdentifier=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
            continue
        job = _wait_for(lambda: bs.get_search_job(SearchJobIdentifier=job_id),
                        lambda r: r["Status"] in ("STOPPED", "COMPLETED", "FAILED"), 90.0)
        if job["Status"] == "STOPPED":
            return job
    raise AssertionError("no search job reached STOPPED after three start-and-stop attempts")


def _exports(bs, **filters) -> list:
    found = []
    for page in bs.get_paginator("list_search_result_export_jobs").paginate(**filters):
        found.extend(page["ExportJobs"])
    return found


@tags("axis:happy-path", "cap:c4", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Tags passed to StartSearchResultExportJob are readable on the export job's ARN, and the
    export of a stopped search job ends COMPLETED: GetSearchResultExportJob names its source job and
    destination, and a Status filter on the listing admits it under COMPLETED and not under FAILED.
    """
    bs = ctx.client("backupsearch")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-bks-tagexp-").lower()
    _make_bucket(ctx, s3, bucket)

    job = _search_job_stopped_at_start(ctx, bs)
    job_id = job["SearchJobIdentifier"]
    spec = {"s3ExportSpecification": {"DestinationBucket": bucket, "DestinationPrefix": "results/"}}
    wanted_tags = {"sim2real": CHECK, "team": "restore-drill"}

    started = bs.start_search_result_export_job(
        SearchJobIdentifier=job_id, ExportSpecification=spec, Tags=wanted_tags
    )
    export_id = started["ExportJobIdentifier"]
    export_arn = started["ExportJobArn"]
    # The bucket goes only once the export has stopped writing to it.
    ctx.on_cleanup(lambda eid=export_id: _wait_for(
        lambda: bs.get_search_result_export_job(ExportJobIdentifier=eid)["Status"],
        lambda s: s != "RUNNING", 45.0))

    expected_arn = f"arn:aws:backup-search:{ctx.region}:{ctx.account}:search-export-job/{export_id}"
    assert export_arn == expected_arn, (
        f"export job ARN does not follow the region, account and export id: shape "
        f"{export_arn.rsplit('/', 1)[0]!r}, ends with the id: {export_arn.endswith(export_id)}"
    )

    on_arn = bs.list_tags_for_resource(ResourceArn=export_arn)["Tags"]
    assert on_arn == wanted_tags, f"expected tags {wanted_tags!r} on the export job, got {on_arn!r}"

    final = _wait_for(lambda: bs.get_search_result_export_job(ExportJobIdentifier=export_id),
                      lambda r: r["Status"] != "RUNNING", 180.0)
    assert final["Status"] == "COMPLETED", (
        f"expected the export of a stopped search job to end COMPLETED, got {final['Status']!r} "
        f"({final.get('StatusMessage')!r})"
    )
    assert final["SearchJobArn"] == job["SearchJobArn"], (
        "the export job does not name the search job it was started from"
    )
    assert final["ExportSpecification"] == spec, (
        f"expected destination {spec!r}, got {final['ExportSpecification']!r}"
    )
    assert final["CompletionTime"] >= final["CreationTime"], (
        f"completion {final['CompletionTime']!r} precedes creation {final['CreationTime']!r}"
    )

    completed = [e["ExportJobIdentifier"] for e in _exports(bs, SearchJobIdentifier=job_id,
                                                            Status="COMPLETED")]
    assert completed == [export_id], (
        f"expected only this export under Status=COMPLETED, got {len(completed)} job(s), "
        f"this one present: {export_id in completed}"
    )
    failed = _exports(bs, SearchJobIdentifier=job_id, Status="FAILED")
    assert failed == [], f"expected no export under Status=FAILED, got {failed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
