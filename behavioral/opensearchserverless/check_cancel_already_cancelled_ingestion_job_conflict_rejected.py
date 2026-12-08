"""cancel-already-cancelled-ingestion-job-conflict-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-already-cancelled-ingestion-job-conflict-rejected"
GROUP = "ingestion-jobs"
SERVICES = ["opensearchserverless"]

_DONE = {"COMPLETED", "CANCELLED", "FAILED", "CREATE_FAILED", "CANCEL_FAILED"}
_INDEX = "ledger"
_PREFIX = "batch/"
# Enough objects that ingesting them outlasts the first legal cancel.
_PARTS = 12
_ROWS = 400
_ID = re.compile(r"^[a-z0-9]{3,40}$")
_JOB = re.compile(r"^[a-z0-9]{20,64}$")


def _name(ctx, prefix: str, limit: int) -> str:
    """A unique name of lowercase letters, digits and single hyphens within ``limit`` chars."""
    text = re.sub(r"[^a-z0-9-]+", "-", ctx.unique_name(prefix).lower())
    return re.sub(r"-{2,}", "-", text)[:limit].strip("-")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return min(cap, max(left - 90.0, 20.0)) if left else cap


def _until(read, ok, *, budget_s: float, label: str, most_s: float = 15.0):
    """Read until ``ok(value)``; the pause starts at 2 s and grows to ``most_s``."""
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, most_s)


def _collection(osc, cid: str) -> dict:
    rows = osc.batch_get_collection(ids=[cid]).get("collectionDetails") or []
    return rows[0] if rows else {"status": "ABSENT"}


def _drop_collection(ctx, osc, cid: str) -> None:
    _teardown(lambda: osc.delete_collection(id=cid), "ResourceNotFoundException")()
    _until(lambda: _collection(osc, cid), lambda c: c["status"] == "ABSENT",
           budget_s=_wait_s(ctx, 600.0), label=f"collection {cid} deleted")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or []]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for key in keys:
        s3.delete_object(Bucket=bucket, Key=key)
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _drop_role(iam, role: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="bulk-load"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _session(ctx, role_arn: str) -> dict:
    """Temporary credentials of the check's role; a new trust policy can take a few seconds."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="bulk-load")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("assume_role never succeeded")


def _granted(attempt_call, denied: str) -> None:
    """Retry while IAM or the data access policy still answers ``denied``; at most 10 tries."""
    for attempt in range(10):
        try:
            attempt_call()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))


def _finish_job(ctx, osc, cid: str, jid: str) -> None:
    """A job still running is cancelled, then read until it reaches a terminal status."""
    now = osc.get_ingestion_job(collectionId=cid, ingestionJobId=jid)["ingestionJobDetail"]
    if now["status"] not in _DONE | {"CANCELLING"}:
        _teardown(lambda: osc.cancel_ingestion_job(collectionId=cid, ingestionJobId=jid),
                  "ConflictException")()
    _until(lambda: osc.get_ingestion_job(collectionId=cid, ingestionJobId=jid),
           lambda r: r["ingestionJobDetail"]["status"] in _DONE,
           budget_s=_wait_s(ctx, 900.0), label=f"ingestion job {jid} terminal")


def _ndjson(rows: list) -> bytes:
    return ("\n".join(json.dumps(r) for r in rows) + "\n").encode()


def _estate(ctx, tag_list: list):
    """A NextGen collection, a bucket of NDJSON objects and a role allowed to load them.

    Returns ``(caller, collection_id, job_source)``, the client acting as that role.
    """
    osc = ctx.client("opensearchserverless")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    coll_name = _name(ctx, "sim2real-bulkx-", 32)
    enc = _name(ctx, "sim2real-bulkxenc-", 32)
    osc.create_security_policy(type="encryption", name=enc, policy=json.dumps({
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}],
        "AWSOwnedKey": True}))
    ctx.on_cleanup(_teardown(lambda: osc.delete_security_policy(type="encryption", name=enc),
                             "ResourceNotFoundException"))
    grp = osc.create_collection_group(
        name=_name(ctx, "sim2real-bulkxgrp-", 32), generation="NEXTGEN",
        standbyReplicas="ENABLED", tags=tag_list,
        capacityLimits={"minIndexingCapacityInOCU": 0, "maxIndexingCapacityInOCU": 4,
                        "minSearchCapacityInOCU": 0, "maxSearchCapacityInOCU": 4},
    )["createCollectionGroupDetail"]
    ctx.on_cleanup(_teardown(lambda gid=grp["id"]: osc.delete_collection_group(id=gid),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(grp["id"]), f"collection group id is {len(grp['id'])} chars, not [a-z0-9]"
    cid = osc.create_collection(name=coll_name, type="SEARCH", collectionGroupName=grp["name"],
                                tags=tag_list)["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _drop_collection(ctx, osc, cid))
    assert _ID.fullmatch(cid), f"collection id is {len(cid)} chars, not [a-z0-9]"
    coll = _until(lambda: _collection(osc, cid), lambda c: c["status"] in ("ACTIVE", "FAILED"),
                  budget_s=_wait_s(ctx, 600.0), label=f"collection {cid} ACTIVE")
    assert coll["status"] == "ACTIVE", f"collection ended {coll['status']!r}"
    coll_arn = coll["arn"]

    bucket = _name(ctx, "sim2real-bulkxsrc-", 63)
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for part in range(_PARTS):
        rows = [{"order_ref": f"p{part}-{n}", "qty": n % 9 + 1, "note": f"line {n} of part {part}"}
                for n in range(_ROWS)]
        s3.put_object(Bucket=bucket, Key=f"{_PREFIX}part-{part:02d}.ndjson", Body=_ndjson(rows),
                      ContentType="application/x-ndjson")

    role = _name(ctx, "sim2real-bulkxload-", 64)
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="bulk-load", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": [coll_arn, f"{coll_arn}/*"],
             "Action": ["aoss:CreateIngestionJob", "aoss:GetIngestionJob",
                        "aoss:ListIngestionJobs", "aoss:CancelIngestionJob", "aoss:TagResource"]},
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": coll_arn},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))
    dap = _name(ctx, "sim2real-bulkxdap-", 32)
    osc.create_access_policy(type="data", name=dap, policy=json.dumps([{
        "Principal": [role_arn],
        "Rules": [{"ResourceType": "index", "Resource": [f"index/{coll_name}/{_INDEX}*"],
                   "Permission": ["aoss:CreateIndex", "aoss:DescribeIndex", "aoss:UpdateIndex",
                                  "aoss:WriteDocument"]}]}]))
    ctx.on_cleanup(_teardown(lambda: osc.delete_access_policy(type="data", name=dap),
                             "ResourceNotFoundException"))

    creds = _session(ctx, role_arn)
    # The role's grant is new: wait until it can list its own bucket.
    _granted(lambda: ctx.client("s3", creds=creds).list_objects_v2(Bucket=bucket, Prefix=_PREFIX),
             "AccessDenied")
    source = {"s3": {"bucket": f"arn:aws:s3:::{bucket}", "bucketOwnerAccountId": ctx.account,
                     "keyPrefix": _PREFIX}}
    return ctx.client("opensearchserverless", creds=creds), cid, source


def _cancel_early(ctx, caller, cid: str, source: dict, job_name: str, tag_list: list):
    """Create a job and cancel it at the first moment the cancel is legal (once it leaves CREATING).

    Returns ``(job_id, cancel_answer)``; a cancel refused on any other status fails the check.
    """
    made = None
    for attempt in range(10):
        try:
            made = caller.create_ingestion_job(collectionId=cid, ingestionJobName=job_name,
                                               indexName=_INDEX, source=source,
                                               tags=tag_list)["ingestionJobDetail"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    jid = made["ingestionJobId"]
    ctx.on_cleanup(lambda: _finish_job(ctx, caller, cid, jid))
    assert _JOB.fullmatch(jid), f"ingestion job id is {len(jid)} chars, not [a-z0-9]"
    end = time.monotonic() + _wait_s(ctx, 300.0)
    while True:
        try:
            return jid, caller.cancel_ingestion_job(collectionId=cid, ingestionJobId=jid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        now = caller.get_ingestion_job(collectionId=cid, ingestionJobId=jid)["ingestionJobDetail"]
        if now["status"] != "CREATING":
            raise AssertionError(f"the cancel was refused on a job reading {now['status']!r}")
        if time.monotonic() >= end:
            raise AssertionError(f"ingestion job {jid} still CREATING after the wait")
        time.sleep(1.0)


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of a refused call; a call that is accepted raises with its answer."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A second CancelIngestionJob on a job that is already CANCELLED answers ConflictException,
    and the job keeps its status, revision and statistics; the first cancel was accepted.
    """
    tag_list = [{"key": "sim2real", "value": CHECK}]
    caller, cid, source = _estate(ctx, tag_list)
    job_name = _name(ctx, "sim2real-bulkxjob-", 32)
    # Legal neighbour: the first cancel, issued once the job leaves CREATING, is accepted.
    jid, first = _cancel_early(ctx, caller, cid, source, job_name, tag_list)
    assert first.get("ingestionJobId") == jid, f"the first cancel answered {first!r}"

    end = _until(lambda: caller.get_ingestion_job(collectionId=cid, ingestionJobId=jid),
                 lambda r: r["ingestionJobDetail"]["status"] in _DONE,
                 budget_s=_wait_s(ctx, 900.0), label=f"ingestion job {jid} terminal",
                 )["ingestionJobDetail"]
    assert end["status"] == "CANCELLED", f"the cancelled job ended {end['status']!r}"

    code, message = _refused(lambda: caller.cancel_ingestion_job(collectionId=cid,
                                                                 ingestionJobId=jid))
    assert code == "ConflictException", f"cancelling a CANCELLED job gave {code!r}: {message!r}"
    assert message == ("Ingestion job cannot be cancelled because it is not in ACTIVE, "
                       "CREATE_FAILED, or CANCEL_FAILED status."), f"refusal message {message!r}"

    after = caller.get_ingestion_job(collectionId=cid, ingestionJobId=jid)["ingestionJobDetail"]
    kept = {k: after.get(k) for k in ("status", "revision", "statistics")}
    assert kept == {k: end.get(k) for k in kept}, (
        f"the refused cancel changed the job: {kept!r} vs {({k: end.get(k) for k in kept})!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
