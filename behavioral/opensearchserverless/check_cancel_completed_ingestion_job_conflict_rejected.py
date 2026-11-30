"""cancel-completed-ingestion-job-conflict-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-completed-ingestion-job-conflict-rejected"
GROUP = "ingestion-jobs"
SERVICES = ["opensearchserverless"]

_WAIT_BUDGET_S = 1500.0
_TERMINAL = {"COMPLETED", "CANCELLED", "FAILED", "CREATE_FAILED", "CANCEL_FAILED"}
_RECORDS = [
    {"sku": "kettle-01", "title": "Stovetop kettle", "price": 29},
    {"sku": "mug-07", "title": "Stoneware mug", "price": 12},
]
_PREFIX = "catalog/"
_OBJECT_KEY = _PREFIX + "items.ndjson"
_BULK_PREFIX = "bulk/"
_BULK_OBJECTS = 10
_BULK_ROWS = 300
_TAG = [{"key": "sim2real", "value": CHECK}]
_RESOURCE_ID = re.compile(r"^[a-z0-9]{3,40}$")
_JOB_ID = re.compile(r"^[a-z0-9]{20,64}$")


def _slug(ctx, prefix: str, limit: int) -> str:
    """A unique lowercase name of letters, digits and hyphens that starts with a letter."""
    raw = ctx.unique_name(prefix).lower()
    out = "".join(c if c.isascii() and (c.isalnum() or c == "-") else "-" for c in raw)
    while "--" in out:
        out = out.replace("--", "-")
    return out[:limit].strip("-")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted call raises with what it returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it was accepted: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, *, budget_s: float, what: str, pause_s: float = 2.0,
          max_pause_s: float = 15.0):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause_s)
        pause_s = min(pause_s * 1.5, max_pause_s)


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return min(cap, max(left - 120.0, 30.0)) if left else cap


def _collection_state(osc, coll_id: str) -> dict:
    found = osc.batch_get_collection(ids=[coll_id])
    details = found.get("collectionDetails") or []
    return details[0] if details else {"status": "GONE"}


def _delete_collection(ctx, osc, coll_id: str) -> None:
    try:
        osc.delete_collection(id=coll_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _collection_state(osc, coll_id), lambda c: c["status"] == "GONE",
          budget_s=_budget_s(ctx, 600.0), what=f"deletion of collection {coll_id}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents") or []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _delete_role(iam, role: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="ingestion-caller"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _assume(ctx, role_arn: str) -> dict:
    """Credentials of the check's own role, retried while its new trust policy propagates."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="ingestion-caller")
            c = got["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _settle_job(ctx, osc, coll_id: str, job_id: str) -> None:
    """Cleanup: a job still running is cancelled, then awaited to a terminal status."""
    state = osc.get_ingestion_job(collectionId=coll_id, ingestionJobId=job_id)
    if state["ingestionJobDetail"]["status"] not in _TERMINAL | {"CANCELLING"}:
        _teardown(lambda: osc.cancel_ingestion_job(collectionId=coll_id, ingestionJobId=job_id),
                  "ConflictException")()
    _poll(lambda: osc.get_ingestion_job(collectionId=coll_id, ingestionJobId=job_id),
          lambda r: r["ingestionJobDetail"]["status"] in _TERMINAL,
          budget_s=_budget_s(ctx, 900.0), what=f"ingestion job {job_id} reaching a terminal status")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An ingestion job that has run to COMPLETED cannot be cancelled: CancelIngestionJob answers
    ConflictException, and the job keeps its COMPLETED status and its ingestion statistics, while
    the same call on a job that is still ACTIVE is accepted and the job ends CANCELLED.
    """
    osc = ctx.client("opensearchserverless")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    coll_name = _slug(ctx, "sim2real-ingjob-", 32)
    enc_name = _slug(ctx, "sim2real-ingenc-", 32)
    osc.create_security_policy(
        type="encryption", name=enc_name,
        policy=json.dumps({"Rules": [{"ResourceType": "collection",
                                      "Resource": [f"collection/{coll_name}"]}],
                           "AWSOwnedKey": True}),
    )
    ctx.on_cleanup(_teardown(lambda: osc.delete_security_policy(type="encryption", name=enc_name),
                             "ResourceNotFoundException"))

    group = osc.create_collection_group(
        name=_slug(ctx, "sim2real-ingcg-", 32), generation="NEXTGEN", standbyReplicas="ENABLED",
        capacityLimits={"minIndexingCapacityInOCU": 0, "maxIndexingCapacityInOCU": 4,
                        "minSearchCapacityInOCU": 0, "maxSearchCapacityInOCU": 4},
        tags=_TAG,
    )["createCollectionGroupDetail"]
    ctx.on_cleanup(_teardown(lambda gid=group["id"]: osc.delete_collection_group(id=gid),
                             "ResourceNotFoundException"))
    assert _RESOURCE_ID.fullmatch(group["id"]), (
        f"collection group id has an unexpected shape ({len(group['id'])} chars)"
    )

    coll_id = osc.create_collection(
        name=coll_name, type="SEARCH", collectionGroupName=group["name"], tags=_TAG,
    )["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, osc, coll_id))
    assert _RESOURCE_ID.fullmatch(coll_id), (
        f"collection id has an unexpected shape ({len(coll_id)} chars)"
    )
    coll = _poll(lambda: _collection_state(osc, coll_id),
                 lambda c: c["status"] in ("ACTIVE", "FAILED"),
                 budget_s=_budget_s(ctx, 600.0), what=f"collection {coll_id} becoming ACTIVE")
    assert coll["status"] == "ACTIVE", f"collection ended {coll['status']!r}: {coll!r}"
    coll_arn = coll["arn"]

    bucket = _slug(ctx, "sim2real-ingsrc-", 63)
    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_OBJECT_KEY,
                  Body="\n".join(json.dumps(r) for r in _RECORDS).encode() + b"\n",
                  ContentType="application/x-ndjson")
    for n in range(_BULK_OBJECTS):
        rows = ({"sku": f"bulk-{n}-{i}", "title": f"Bulk item {i}", "price": i % 97}
                for i in range(_BULK_ROWS))
        s3.put_object(Bucket=bucket, Key=f"{_BULK_PREFIX}part-{n:02d}.ndjson",
                      Body="\n".join(json.dumps(r) for r in rows).encode() + b"\n",
                      ContentType="application/x-ndjson")

    role = _slug(ctx, "sim2real-ingcaller-", 64)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="ingestion-caller", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["aoss:CreateIngestionJob", "aoss:GetIngestionJob",
                        "aoss:ListIngestionJobs", "aoss:CancelIngestionJob",
                        "aoss:TagResource"],
             "Resource": [coll_arn, f"{coll_arn}/*"]},
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": coll_arn},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ],
    }))

    index = "products"
    dap_name = _slug(ctx, "sim2real-ingdap-", 32)
    osc.create_access_policy(type="data", name=dap_name, policy=json.dumps([{
        "Rules": [{"ResourceType": "index", "Resource": [f"index/{coll_name}/{index}*"],
                   "Permission": ["aoss:CreateIndex", "aoss:DescribeIndex", "aoss:UpdateIndex",
                                  "aoss:WriteDocument"]}],
        "Principal": [role_arn],
    }]))
    ctx.on_cleanup(_teardown(lambda: osc.delete_access_policy(type="data", name=dap_name),
                             "ResourceNotFoundException"))

    caller = ctx.client("opensearchserverless", creds=_assume(ctx, role_arn))
    job_name = _slug(ctx, "sim2real-ingrun-", 32)
    source = {"s3": {"bucket": f"arn:aws:s3:::{bucket}", "bucketOwnerAccountId": ctx.account,
                     "keyPrefix": _PREFIX}}
    created = None
    for attempt in range(10):
        try:
            created = caller.create_ingestion_job(
                collectionId=coll_id, ingestionJobName=job_name, indexName=index,
                source=source, tags=_TAG,
            )["ingestionJobDetail"]
            break
        except ClientError as exc:
            # The role's identity policy is new; IAM exposes no signal for when it takes effect.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    job_id = created["ingestionJobId"]
    ctx.on_cleanup(lambda: _settle_job(ctx, caller, coll_id, job_id))
    assert _JOB_ID.fullmatch(job_id), (
        f"ingestion job id has an unexpected shape ({len(job_id)} chars)"
    )
    assert created["ingestionJobName"] == job_name, f"create echoed {created!r}"

    done = _poll(lambda: caller.get_ingestion_job(collectionId=coll_id, ingestionJobId=job_id),
                 lambda r: r["ingestionJobDetail"]["status"] in _TERMINAL,
                 budget_s=_budget_s(ctx, _WAIT_BUDGET_S),
                 what=f"ingestion job {job_id} reaching a terminal status")["ingestionJobDetail"]
    assert done["status"] == "COMPLETED", (
        f"expected the job to complete, got {done['status']!r} ({done.get('failureReasons')!r})"
    )
    stats = done.get("statistics", {}).get("s3", {})
    assert stats.get("objectsIngested") == 1 and stats.get("objectsFailed") == 0, (
        f"expected one object ingested and none failed, got {stats!r}"
    )

    code, message = _refusal(
        lambda: caller.cancel_ingestion_job(collectionId=coll_id, ingestionJobId=job_id)
    )
    assert code == "ConflictException", f"cancelling a COMPLETED job gave {code!r}: {message!r}"
    assert message == (
        "Ingestion job cannot be cancelled because it is not in ACTIVE, CREATE_FAILED, "
        "or CANCEL_FAILED status."
    ), f"cancel refusal message was {message!r}"

    after = caller.get_ingestion_job(collectionId=coll_id, ingestionJobId=job_id)
    after = after["ingestionJobDetail"]
    assert after["status"] == "COMPLETED", (
        f"after the refused cancel the job reads {after['status']!r}, expected COMPLETED"
    )
    assert after.get("statistics", {}).get("s3", {}) == stats, (
        f"statistics moved after the refused cancel: {after.get('statistics')!r} vs {stats!r}"
    )
    listed = caller.list_ingestion_jobs(collectionId=coll_id)["ingestionJobSummaries"]
    mine = [j for j in listed if j.get("ingestionJobId") == job_id]
    assert len(mine) == 1 and mine[0].get("status") == "COMPLETED", (
        f"ListIngestionJobs should hold the job once as COMPLETED, got {listed!r}"
    )

    # Positive control: the same call on a job that is still ingesting is accepted.
    live = caller.create_ingestion_job(
        collectionId=coll_id, ingestionJobName=_slug(ctx, "sim2real-ingctl-", 32),
        indexName=f"{index}-bulk", tags=_TAG,
        source={"s3": {**source["s3"], "keyPrefix": _BULK_PREFIX}},
    )["ingestionJobDetail"]
    live_id = live["ingestionJobId"]
    ctx.on_cleanup(lambda: _settle_job(ctx, caller, coll_id, live_id))
    assert _JOB_ID.fullmatch(live_id), (
        f"ingestion job id has an unexpected shape ({len(live_id)} chars)"
    )
    started = _poll(
        lambda: caller.get_ingestion_job(collectionId=coll_id, ingestionJobId=live_id),
        lambda r: r["ingestionJobDetail"]["status"] != "CREATING",
        budget_s=_budget_s(ctx, 600.0), what=f"ingestion job {live_id} leaving CREATING",
        max_pause_s=2.0,
    )["ingestionJobDetail"]
    assert started["status"] == "ACTIVE", (
        f"the control job should be ACTIVE once created, got {started['status']!r}"
    )
    cancelled = caller.cancel_ingestion_job(collectionId=coll_id, ingestionJobId=live_id)
    assert cancelled["ingestionJobId"] == live_id and cancelled["collectionId"] == coll_id, (
        f"cancel answered for another job: {cancelled!r}"
    )
    assert cancelled["status"] in ("CANCELLING", "CANCELLED"), (
        f"an accepted cancel should report CANCELLING or CANCELLED, got {cancelled['status']!r}"
    )
    ended = _poll(lambda: caller.get_ingestion_job(collectionId=coll_id, ingestionJobId=live_id),
                  lambda r: r["ingestionJobDetail"]["status"] in _TERMINAL,
                  budget_s=_budget_s(ctx, 900.0),
                  what=f"ingestion job {live_id} reaching a terminal status")["ingestionJobDetail"]
    assert ended["status"] == "CANCELLED", (
        f"the cancelled control job ended {ended['status']!r}, expected CANCELLED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
