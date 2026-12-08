"""read-set-activation-job-on-active-read-set-lists-in-store."""
from __future__ import annotations

import gzip
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-set-activation-job-on-active-read-set-lists-in-store"
GROUP = "state"
SERVICES = ["omics"]

_JOB_WAIT_S = 900
_SETTLE_WAIT_S = 300
_TERMINAL = {"CANCELLED", "FAILED", "COMPLETED", "COMPLETED_WITH_FAILURES"}
_START_STATES = {"SUBMITTED", "IN_PROGRESS", "COMPLETED"}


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


def _reads(count: int) -> bytes:
    """A small gzip-compressed synthetic single-end FASTQ of ``count`` 24-base reads."""
    bases = "ACGT"
    lines = []
    for i in range(count):
        seq = "".join(bases[(i * 7 + j * 3) % 4] for j in range(24))
        lines += [f"@act_read_{i}", seq, "+", "I" * 24]
    return gzip.compress(("\n".join(lines) + "\n").encode(), mtime=0)


def _abort_if_open(omics, store_id: str, upload_id: str) -> None:
    """Abort the upload only while the store still lists it as open."""
    pages = omics.get_paginator("list_multipart_read_set_uploads").paginate(
        sequenceStoreId=store_id)
    if any(u["uploadId"] == upload_id for page in pages for u in page["uploads"]):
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
    """Delete the read set and wait until the store no longer holds it."""
    errors = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id]).get(
        "errors", [])
    if errors and errors[0].get("code") != "ResourceNotFoundException":
        raise AssertionError(f"BatchDeleteReadSet refused the read set: {errors!r}")
    _wait_for(ctx, lambda: _read_set_gone(omics, store_id, read_set_id), bool, _SETTLE_WAIT_S,
              f"read set {read_set_id} leaving the store")


def _activation_job_ids(omics, store_id: str, **extra) -> dict:
    """Every activation job ListReadSetActivationJobs shows for the store, by id."""
    found, token = {}, None
    while True:
        kwargs = dict(extra, sequenceStoreId=store_id)
        if token:
            kwargs["nextToken"] = token
        page = omics.list_read_set_activation_jobs(**kwargs)
        for job in page.get("activationJobs", []):
            found[job["id"]] = job
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An activation job started on a read set of the store completes with that read set FINISHED
    and is listed by ListReadSetActivationJobs for that store with its id, store, status and times.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/activating-read-sets.html
    """
    omics = ctx.client("omics")

    store = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-omics-actv-"), tags={"sim2real": CHECK})
    store_id = store["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9]{10,36}", store_id), (
        f"CreateSequenceStore answered an id of {len(store_id)} chars that is not 10-36 digits")

    upload = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="subject-act",
        sampleId="sample-act", name=ctx.unique_name("sim2real-actv-rs-"),
        tags={"sim2real": CHECK})
    upload_id = upload["uploadId"]
    ctx.on_cleanup(lambda: _abort_if_open(omics, store_id, upload_id))
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
        payload=_reads(40))["checksum"]
    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}])["readSetId"]
    ctx.on_cleanup(lambda: _drop_read_set(ctx, omics, store_id, read_set_id))
    assert re.fullmatch(r"[0-9]{10,36}", read_set_id), (
        f"CompleteMultipartReadSetUpload answered a read set id of {len(read_set_id)} chars")
    status = _wait_for(
        ctx, lambda: omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"],
        lambda s: s != "PROCESSING_UPLOAD", _SETTLE_WAIT_S,
        f"read set {read_set_id} finishing its upload")
    assert status == "ACTIVE", f"the uploaded read set settled in {status!r}, not ACTIVE"

    started = omics.start_read_set_activation_job(
        sequenceStoreId=store_id, sources=[{"readSetId": read_set_id}],
        clientToken=ctx.unique_name("act-"))
    job_id = started["id"]
    assert re.fullmatch(r"[0-9]{10,36}", job_id), (
        f"StartReadSetActivationJob answered a job id of {len(job_id)} chars that is not digits")
    assert started["sequenceStoreId"] == store_id, (
        f"the job names store {started['sequenceStoreId']!r}, not the one it was started in")
    assert started["status"] in _START_STATES, f"the job started as {started['status']!r}"

    job = _wait_for(
        ctx, lambda: omics.get_read_set_activation_job(sequenceStoreId=store_id, id=job_id),
        lambda j: j["status"] in _TERMINAL, _JOB_WAIT_S, f"activation job {job_id} finishing")
    sources = [(s["readSetId"], s["status"]) for s in job["sources"]]
    assert job["status"] == "COMPLETED", (
        f"the activation job ended {job['status']!r} with sources {sources!r}: "
        f"{job.get('statusMessage')!r}")
    assert sources == [(read_set_id, "FINISHED")], f"the job's sources ended as {sources!r}"

    listed = _wait_for(ctx, lambda: _activation_job_ids(omics, store_id),
                       lambda jobs: job_id in jobs, _SETTLE_WAIT_S, "the store listing its activation job")
    item = listed[job_id]
    assert set(listed) == {job_id}, (
        f"the new store lists {len(listed)} activation jobs, not only the one started in it")
    assert item["sequenceStoreId"] == store_id, f"the listed job names {item['sequenceStoreId']!r}"
    assert item["status"] == "COMPLETED", f"the listed job reads {item['status']!r}"
    assert item["creationTime"] <= item["completionTime"], (
        f"the listed job completed at {item['completionTime']!r}, before it was created at "
        f"{item['creationTime']!r}")

    completed = _activation_job_ids(omics, store_id, filter={"status": "COMPLETED"})
    assert set(completed) == {job_id}, (
        f"status=COMPLETED lists {sorted(completed)!r} for a store whose one job completed")
    failed = _activation_job_ids(omics, store_id, filter={"status": "FAILED"})
    assert failed == {}, f"status=FAILED lists {sorted(failed)!r} for a store with no failed job"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
