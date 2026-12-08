"""read-set-import-job-from-own-bucket-lists-and-filters."""
from __future__ import annotations

import datetime
import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-set-import-job-from-own-bucket-lists-and-filters"
GROUP = "state"
SERVICES = ["omics"]

_JOB_WAIT_S = 900
_SETTLE_WAIT_S = 300
_TERMINAL = {"CANCELLED", "FAILED", "COMPLETED", "COMPLETED_WITH_FAILURES"}
_READ_COUNT = 30


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _wait_for(ctx, read, ready, cap_s: float, what: str):
    """Poll ``read`` until ``ready(value)``; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(2)


def _fastq_gz() -> bytes:
    """A gzip-compressed synthetic single-end FASTQ of ``_READ_COUNT`` 30-base reads."""
    out = []
    for i in range(_READ_COUNT):
        seq = "".join("TGCA"[(i + 5 * j) % 4] for j in range(30))
        out.append(f"@imp_{i:03d}\n{seq}\n+\n{'H' * 30}\n")
    return gzip.compress("".join(out).encode(), mtime=0)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _import_role(ctx, iam, bucket: str) -> str:
    """A role HealthOmics assumes to read the source objects of the check's own bucket."""
    name = ctx.unique_name("sim2real-omics-imp-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    read_only = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-source",
                        PolicyDocument=json.dumps(read_only))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-source"), "NoSuchEntity"))
    return arn


def _store_read_set_ids(omics, store_id: str) -> list:
    pages = omics.get_paginator("list_read_sets").paginate(sequenceStoreId=store_id)
    return [r["id"] for page in pages for r in page.get("readSets", [])]


def _empty_store(ctx, omics, store_id: str) -> None:
    """Delete every read set in the check's own store and wait until none is listed."""
    ids = _store_read_set_ids(omics, store_id)
    if ids:
        errors = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=ids).get("errors", [])
        if errors:
            raise AssertionError(f"BatchDeleteReadSet refused read sets: {errors!r}")
    _wait_for(ctx, lambda: _store_read_set_ids(omics, store_id), lambda left: not left, _SETTLE_WAIT_S,
              f"store {store_id} dropping its read sets")


def _job_settled(ctx, omics, store_id: str, job_id: str) -> None:
    """Wait until the import job is terminal, so nothing it uses is deleted under it."""
    _wait_for(ctx, lambda: omics.get_read_set_import_job(sequenceStoreId=store_id,
                                                          id=job_id)["status"],
              lambda s: s in _TERMINAL, _JOB_WAIT_S, f"import job {job_id} settling")


def _start_import(omics, store_id: str, role_arn: str, sources: list):
    """StartReadSetImportJob, retried a bounded number of times while the new role is not yet
    assumable."""
    for attempt in range(8):
        try:
            return omics.start_read_set_import_job(
                sequenceStoreId=store_id, roleArn=role_arn, sources=sources)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _listed_import_jobs(omics, store_id: str, **extra) -> dict:
    found, token = {}, None
    while True:
        kwargs = dict(extra, sequenceStoreId=store_id)
        if token:
            kwargs["nextToken"] = token
        page = omics.list_read_set_import_jobs(**kwargs)
        found.update({j["id"]: j for j in page.get("importJobs", [])})
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A FASTQ imported from the check's own bucket completes as a read set of the counted reads;
    ListReadSetImportJobs lists the job with its role, and its status and creation-time filters
    include or exclude it.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/import-sequence-store.html
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-omics-imp-")[:63].lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="in/reads.fastq.gz", Body=_fastq_gz())

    role_arn = _import_role(ctx, iam, bucket)

    store = omics.create_sequence_store(name=ctx.unique_name("sim2real-omics-imp-"),
                                        tags={"sim2real": CHECK})
    store_id = store["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(lambda: _empty_store(ctx, omics, store_id))
    assert re.fullmatch(r"[0-9]{10,36}", store_id), (
        f"CreateSequenceStore answered an id of {len(store_id)} chars that is not 10-36 digits")
    store_created = store["creationTime"]

    read_set_name = ctx.unique_name("sim2real-imp-rs-")
    # fixed-wait: a new role exposes no condition that says HealthOmics can assume it yet.
    time.sleep(10)
    started = _start_import(omics, store_id, role_arn, [{
        "sourceFiles": {"source1": f"s3://{bucket}/in/reads.fastq.gz"},
        "sourceFileType": "FASTQ", "subjectId": "subject-imp", "sampleId": "sample-imp",
        "name": read_set_name, "tags": {"sim2real": CHECK}}])
    job_id = started["id"]
    ctx.on_cleanup(lambda: _job_settled(ctx, omics, store_id, job_id))
    assert re.fullmatch(r"[0-9]{10,36}", job_id), (
        f"StartReadSetImportJob answered a job id of {len(job_id)} chars that is not digits")
    assert started["sequenceStoreId"] == store_id, (
        f"the job names store {started['sequenceStoreId']!r}, not the one it was started in")
    assert started["roleArn"] == role_arn, "the job does not echo the role it was started with"
    assert started["status"] in ("SUBMITTED", "IN_PROGRESS", "COMPLETED"), (
        f"the job started as {started['status']!r}")

    job = _wait_for(ctx, lambda: omics.get_read_set_import_job(sequenceStoreId=store_id,
                                                               id=job_id),
                    lambda j: j["status"] in _TERMINAL, _JOB_WAIT_S, f"import job {job_id} finishing")
    states = [(s.get("status"), s.get("statusMessage")) for s in job["sources"]]
    assert job["status"] == "COMPLETED", (
        f"the import job ended {job['status']!r} ({job.get('statusMessage')!r}), sources {states!r}")
    assert [s["status"] for s in job["sources"]] == ["FINISHED"], f"sources ended {states!r}"
    read_set_id = job["sources"][0]["readSetId"]
    assert re.fullmatch(r"[0-9]{10,36}", read_set_id), (
        f"the finished source names a read set id of {len(read_set_id)} chars")

    meta = _wait_for(ctx, lambda: omics.get_read_set_metadata(sequenceStoreId=store_id,
                                                              id=read_set_id),
                     lambda m: m["status"] == "ACTIVE", _SETTLE_WAIT_S, f"read set {read_set_id} active")
    assert meta["name"] == read_set_name, f"the imported read set is named {meta['name']!r}"
    assert meta["creationType"] == "IMPORT", f"the read set was created by {meta['creationType']!r}"
    counted = meta["sequenceInformation"]["totalReadCount"]
    assert counted == _READ_COUNT, (
        f"the imported read set counts {counted!r} reads, not the {_READ_COUNT} in the source file")

    listed = _listed_import_jobs(omics, store_id)
    assert set(listed) == {job_id}, (
        f"the new store lists {len(listed)} import jobs, not only the one started in it")
    item = listed[job_id]
    assert item["sequenceStoreId"] == store_id, f"the listed job names {item['sequenceStoreId']!r}"
    assert item["roleArn"] == role_arn, "the listed job does not carry the role it ran with"
    assert item["status"] == "COMPLETED", f"the listed job reads {item['status']!r}"
    assert item["creationTime"] <= item["completionTime"], (
        f"the listed job completed at {item['completionTime']!r}, before its creation at "
        f"{item['creationTime']!r}")

    by_status = _listed_import_jobs(omics, store_id, filter={"status": "COMPLETED"})
    assert set(by_status) == {job_id}, f"status=COMPLETED lists {sorted(by_status)!r}"
    by_failed = _listed_import_jobs(omics, store_id, filter={"status": "FAILED"})
    assert by_failed == {}, f"status=FAILED lists {sorted(by_failed)!r} with no failed job"
    before_store = store_created - datetime.timedelta(minutes=1)
    after = _listed_import_jobs(omics, store_id, filter={"createdAfter": before_store})
    assert set(after) == {job_id}, f"createdAfter a minute before the store lists {sorted(after)!r}"
    earlier = _listed_import_jobs(omics, store_id, filter={"createdBefore": before_store})
    assert earlier == {}, (
        f"createdBefore a minute before the store existed lists {sorted(earlier)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
