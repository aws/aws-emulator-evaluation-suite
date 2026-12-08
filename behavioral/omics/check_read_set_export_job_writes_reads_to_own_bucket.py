"""read-set-export-job-writes-reads-to-own-bucket."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-set-export-job-writes-reads-to-own-bucket"
GROUP = "state"
SERVICES = ["omics"]

_JOB_WAIT_S = 900
_SETTLE_WAIT_S = 300
_TERMINAL = {"CANCELLED", "FAILED", "COMPLETED", "COMPLETED_WITH_FAILURES"}
_NAMES = [f"exp_{i:02d}" for i in range(25)]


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
    """Gzip-compressed FASTQ whose read names are ``_NAMES``, 20 bases each."""
    body = "".join(
        f"@{n}\n{''.join('GATC'[(k + 3 * j) % 4] for j in range(20))}\n+\n{'E' * 20}\n"
        for k, n in enumerate(_NAMES))
    return gzip.compress(body.encode(), mtime=0)


def _read_names(blob: bytes) -> list:
    """The read names of a FASTQ, gzip-compressed or not."""
    text = gzip.decompress(blob) if blob[:2] == b"\x1f\x8b" else blob
    lines = text.decode().splitlines()
    return [lines[i][1:].split()[0] for i in range(0, len(lines), 4) if lines[i].startswith("@")]


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _export_role(ctx, iam, bucket: str) -> str:
    """A role HealthOmics assumes to write the exported files into the check's own bucket."""
    name = ctx.unique_name("sim2real-omics-exp-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    write = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload",
                    "s3:ListMultipartUploadParts"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="write-export", PolicyDocument=json.dumps(write))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-export"), "NoSuchEntity"))
    return arn


def _abort_if_open(omics, store_id: str, upload_id: str) -> None:
    """Abort the upload only while the store still lists it as open."""
    pages = omics.get_paginator("list_multipart_read_set_uploads").paginate(
        sequenceStoreId=store_id)
    if any(u["uploadId"] == upload_id for page in pages for u in page.get("uploads", [])):
        omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)


def _read_set_gone(omics, store_id: str, read_set_id: str) -> bool:
    try:
        status = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return status == "DELETED"


def _drop_read_set(ctx, omics, store_id: str, read_set_id: str) -> None:
    errors = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id]).get(
        "errors", [])
    if errors and errors[0].get("code") != "ResourceNotFoundException":
        raise AssertionError(f"BatchDeleteReadSet refused the read set: {errors!r}")
    _wait_for(ctx, lambda: _read_set_gone(omics, store_id, read_set_id), bool, _SETTLE_WAIT_S,
              f"read set {read_set_id} leaving the store")


def _job_settled(ctx, omics, store_id: str, job_id: str) -> None:
    """Wait until the export job is terminal, so nothing it writes with is deleted under it."""
    _wait_for(ctx, lambda: omics.get_read_set_export_job(sequenceStoreId=store_id,
                                                          id=job_id)["status"],
              lambda s: s in _TERMINAL, _JOB_WAIT_S, f"export job {job_id} settling")


def _start_export(omics, store_id: str, destination: str, role_arn: str, read_set_id: str):
    """StartReadSetExportJob, retried a bounded number of times while the new role is not yet
    assumable."""
    for attempt in range(8):
        try:
            return omics.start_read_set_export_job(
                sequenceStoreId=store_id, destination=destination, roleArn=role_arn,
                sources=[{"readSetId": read_set_id}])
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _listed_export_jobs(omics, store_id: str, **extra) -> dict:
    found, token = {}, None
    while True:
        kwargs = dict(extra, sequenceStoreId=store_id)
        if token:
            kwargs["nextToken"] = token
        page = omics.list_read_set_export_jobs(**kwargs)
        found.update({j["id"]: j for j in page.get("exportJobs", [])})
        token = page.get("nextToken")
        if not token:
            return found


def _exported_keys(s3, bucket: str, prefix: str) -> list:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An export job copies an uploaded read set into the check's own bucket under the destination
    prefix with the reads it was uploaded with, and ListReadSetExportJobs lists the job with that
    destination, filterable by status.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_StartReadSetExportJob.html
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-omics-exp-")[:63].lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _export_role(ctx, iam, bucket)

    store_id = omics.create_sequence_store(name=ctx.unique_name("sim2real-omics-exp-"),
                                           tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9]{10,36}", store_id), (
        f"CreateSequenceStore answered an id of {len(store_id)} chars that is not 10-36 digits")

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="subject-exp",
        sampleId="sample-exp", name=ctx.unique_name("sim2real-exp-rs-"),
        tags={"sim2real": CHECK})["uploadId"]
    ctx.on_cleanup(lambda: _abort_if_open(omics, store_id, upload_id))
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
        payload=_fastq_gz())["checksum"]
    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}])["readSetId"]
    ctx.on_cleanup(lambda: _drop_read_set(ctx, omics, store_id, read_set_id))
    assert re.fullmatch(r"[0-9]{10,36}", read_set_id), (
        f"CompleteMultipartReadSetUpload answered a read set id of {len(read_set_id)} chars")
    meta = _wait_for(ctx, lambda: omics.get_read_set_metadata(sequenceStoreId=store_id,
                                                              id=read_set_id),
                     lambda m: m["status"] != "PROCESSING_UPLOAD", _SETTLE_WAIT_S,
                     f"read set {read_set_id} finishing its upload")
    assert meta["status"] == "ACTIVE", (
        f"the uploaded read set settled in {meta['status']!r}: {meta.get('statusMessage')!r}")

    destination = f"s3://{bucket}/export/"
    # fixed-wait: a new role exposes no condition that says HealthOmics can assume it yet.
    time.sleep(10)
    started = _start_export(omics, store_id, destination, role_arn, read_set_id)
    job_id = started["id"]
    ctx.on_cleanup(lambda: _job_settled(ctx, omics, store_id, job_id))
    assert re.fullmatch(r"[0-9]{10,36}", job_id), (
        f"StartReadSetExportJob answered a job id of {len(job_id)} chars that is not digits")
    assert started["sequenceStoreId"] == store_id, (
        f"the job names store {started['sequenceStoreId']!r}, not the one it was started in")
    assert started["destination"] == destination, (
        f"the job echoes destination {started['destination']!r}, not {destination!r}")
    assert started["status"] in ("SUBMITTED", "IN_PROGRESS", "COMPLETED"), (
        f"the job started as {started['status']!r}")

    job = _wait_for(ctx, lambda: omics.get_read_set_export_job(sequenceStoreId=store_id,
                                                               id=job_id),
                    lambda j: j["status"] in _TERMINAL, _JOB_WAIT_S, f"export job {job_id} finishing")
    assert job["status"] == "COMPLETED", (
        f"the export job ended {job['status']!r}: {job.get('statusMessage')!r}, "
        f"readSets {job.get('readSets')!r}")

    keys = _exported_keys(s3, bucket, "export/")
    assert keys, "the completed export wrote no object under the destination prefix"
    names = []
    for key in keys:
        names += _read_names(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    assert sorted(names) == sorted(_NAMES), (
        f"the exported objects {keys!r} hold {len(names)} reads, not the {len(_NAMES)} uploaded")

    listed = _listed_export_jobs(omics, store_id)
    assert set(listed) == {job_id}, (
        f"the new store lists {len(listed)} export jobs, not only the one started in it")
    item = listed[job_id]
    assert item["sequenceStoreId"] == store_id, f"the listed job names {item['sequenceStoreId']!r}"
    assert item["destination"] == destination, f"the listed job reads {item['destination']!r}"
    assert item["status"] == "COMPLETED", f"the listed job reads {item['status']!r}"
    assert item["creationTime"] <= item["completionTime"], (
        f"the listed job completed at {item['completionTime']!r}, before its creation at "
        f"{item['creationTime']!r}")
    by_status = _listed_export_jobs(omics, store_id, filter={"status": "COMPLETED"})
    assert set(by_status) == {job_id}, f"status=COMPLETED lists {sorted(by_status)!r}"
    running = _listed_export_jobs(omics, store_id, filter={"status": "IN_PROGRESS"})
    assert running == {}, f"status=IN_PROGRESS lists {sorted(running)!r} after the job completed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
