"""list-ingestion-jobs-pages-own-completed-jobs."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-ingestion-jobs-pages-own-completed-jobs"
GROUP = "ingestion-jobs"
SERVICES = ["opensearchserverless"]

_ID = re.compile(r"^[a-z0-9]{3,40}$")
_JOB = re.compile(r"^[a-z0-9]{20,64}$")
_ENDED = {"COMPLETED", "CANCELLED", "FAILED", "CREATE_FAILED", "CANCEL_FAILED"}
_TAGS = [{"key": "sim2real", "value": CHECK}]
_DOCS = {
    "orders/": [{"order": "A-100", "qty": 2}, {"order": "A-101", "qty": 5}],
    "returns/": [{"order": "A-100", "reason": "damaged"}],
}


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
    return min(cap, max(left - 150.0, 30.0)) if left is not None else cap


def _until(read, done, *, budget_s: float, what: str, ceiling_s: float = 10.0):
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {got!r}")
        time.sleep(pause)  # poll-interval: backs off from 2 s while a job or collection settles
        pause = min(pause * 1.5, ceiling_s)


def _collection(osc, cid: str) -> dict:
    rows = osc.batch_get_collection(ids=[cid]).get("collectionDetails") or []
    return rows[0] if rows else {"status": "ABSENT"}


def _drop_collection(ctx, osc, cid: str) -> None:
    _teardown(lambda: osc.delete_collection(id=cid), "ResourceNotFoundException")()
    _until(lambda: _collection(osc, cid), lambda c: c["status"] == "ABSENT",
           budget_s=_wait_s(ctx, 600.0), what=f"collection {cid} deleted")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        objects = s3.list_objects_v2(Bucket=bucket).get("Contents") or []
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for obj in objects:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _drop_role(iam, role: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="job-caller"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _role_client(ctx, role_arn: str):
    """An OpenSearch Serverless client signed as the check's role, once its trust takes effect."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="job-caller")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    return ctx.client("opensearchserverless", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})


def _start_job(caller, cid: str, name: str, index: str, source: dict) -> dict:
    for attempt in range(10):
        try:
            return caller.create_ingestion_job(collectionId=cid, ingestionJobName=name,
                                               indexName=index, source=source,
                                               tags=_TAGS)["ingestionJobDetail"]
        except ClientError as exc:
            # A new role's identity policy takes effect with no signal to poll.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _settle(ctx, caller, cid: str, jid: str) -> None:
    """A job still running is cancelled and then awaited to a status it ends in."""
    got = caller.get_ingestion_job(collectionId=cid, ingestionJobId=jid)["ingestionJobDetail"]
    if got["status"] == "ACTIVE":
        _teardown(lambda: caller.cancel_ingestion_job(collectionId=cid, ingestionJobId=jid),
                  "ConflictException")()
    _until(lambda: caller.get_ingestion_job(collectionId=cid, ingestionJobId=jid),
           lambda r: r["ingestionJobDetail"]["status"] in _ENDED,
           budget_s=_wait_s(ctx, 900.0), what=f"job {jid} ending")


def _paged(caller, cid: str, size: int | None) -> list[dict]:
    rows: list[dict] = []
    token = None
    for _ in range(50):
        kw: dict = {"collectionId": cid}
        if size:
            kw["maxResults"] = size
        if token:
            kw["nextToken"] = token
        page = caller.list_ingestion_jobs(**kw)
        if size:
            assert len(page["ingestionJobSummaries"]) <= size, (
                f"maxResults={size} returned {len(page['ingestionJobSummaries'])} summaries"
            )
        rows.extend(page["ingestionJobSummaries"])
        token = page.get("nextToken")
        if not token:
            return rows
    raise AssertionError("ListIngestionJobs kept returning nextToken after 50 pages")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListIngestionJobs on a new collection is empty, then lists exactly the two jobs started in
    it, each once across one-item pages, with the name, index, ARN and COMPLETED status it ran.
    """
    osc = ctx.client("opensearchserverless")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    group = osc.create_collection_group(
        name=ctx.unique_name("sim2real-ljgrp-"), generation="NEXTGEN", standbyReplicas="ENABLED",
        capacityLimits={"minIndexingCapacityInOCU": 0, "maxIndexingCapacityInOCU": 2,
                        "minSearchCapacityInOCU": 0, "maxSearchCapacityInOCU": 2},
        tags=_TAGS,
    )["createCollectionGroupDetail"]
    ctx.on_cleanup(_teardown(lambda gid=group["id"]: osc.delete_collection_group(id=gid),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(group["id"]), f"collection group id is {len(group['id'])} chars"

    coll_name = ctx.unique_name("sim2real-ljcoll-")
    cid = osc.create_collection(
        name=coll_name, type="SEARCH", collectionGroupName=group["name"],
        encryptionConfig={"aWSOwnedKey": True}, tags=_TAGS,
    )["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _drop_collection(ctx, osc, cid))
    assert _ID.fullmatch(cid), f"collection id is {len(cid)} chars"
    coll = _until(lambda: _collection(osc, cid), lambda c: c["status"] in ("ACTIVE", "FAILED"),
                  budget_s=_wait_s(ctx, 900.0), what=f"collection {cid} ACTIVE")
    assert coll["status"] == "ACTIVE", f"collection ended {coll['status']!r}"
    coll_arn = coll["arn"]

    bucket = ctx.unique_name("sim2real-ljsrc-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for prefix, docs in _DOCS.items():
        s3.put_object(Bucket=bucket, Key=f"{prefix}part-0.ndjson",
                      Body="".join(json.dumps(d) + "\n" for d in docs).encode(),
                      ContentType="application/x-ndjson")

    role = ctx.unique_name("sim2real-ljcaller-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="job-caller", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": [coll_arn, f"{coll_arn}/*"],
             "Action": ["aoss:CreateIngestionJob", "aoss:GetIngestionJob",
                        "aoss:ListIngestionJobs", "aoss:CancelIngestionJob", "aoss:TagResource"]},
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": coll_arn},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        ]}))

    access = ctx.unique_name("sim2real-ljdap-")
    osc.create_access_policy(type="data", name=access, policy=json.dumps([{
        "Principal": [role_arn],
        "Rules": [{"ResourceType": "index", "Resource": [f"index/{coll_name}/*"],
                   "Permission": ["aoss:CreateIndex", "aoss:DescribeIndex", "aoss:UpdateIndex",
                                  "aoss:WriteDocument"]}],
    }]))
    ctx.on_cleanup(_teardown(lambda: osc.delete_access_policy(type="data", name=access),
                             "ResourceNotFoundException"))

    caller = _role_client(ctx, role_arn)
    empty = _paged(caller, cid, None)
    assert empty == [], f"a collection with no jobs listed {empty!r}"

    started: dict[str, dict] = {}
    for prefix in _DOCS:
        stem = prefix.rstrip("/")
        name = ctx.unique_name(f"sim2real-{stem}-")
        detail = _start_job(caller, cid, name, f"{stem}-idx", {"s3": {
            "bucket": f"arn:aws:s3:::{bucket}", "bucketOwnerAccountId": ctx.account,
            "keyPrefix": prefix}})
        jid = detail["ingestionJobId"]
        ctx.on_cleanup(lambda j=jid: _settle(ctx, caller, cid, j))
        assert _JOB.fullmatch(jid), f"ingestion job id is {len(jid)} chars"
        assert detail["arn"] == f"{coll_arn}/ingestion-job/{jid}", (
            f"job ARN does not extend the collection ARN with its id ({len(detail['arn'])} chars)"
        )
        started[jid] = {"name": name, "index": f"{stem}-idx", "arn": detail["arn"]}

    for jid in started:
        ended = _until(lambda j=jid: caller.get_ingestion_job(collectionId=cid, ingestionJobId=j),
                       lambda r: r["ingestionJobDetail"]["status"] in _ENDED,
                       budget_s=_wait_s(ctx, 1200.0), what=f"job {jid} ending")
        status = ended["ingestionJobDetail"]["status"]
        assert status == "COMPLETED", (
            f"job ended {status!r}: {ended['ingestionJobDetail'].get('failureReasons')!r}"
        )

    one_by_one = _paged(caller, cid, 1)
    ids = [r["ingestionJobId"] for r in one_by_one]
    assert sorted(ids) == sorted(started), (
        f"one-item pages listed {len(ids)} job(s), {len(set(ids))} distinct; expected the 2 started"
    )
    for row in one_by_one:
        want = started[row["ingestionJobId"]]
        got = (row["ingestionJobName"], row["indexName"], row["arn"] == want["arn"], row["status"])
        assert got == (want["name"], want["index"], True, "COMPLETED"), (
            f"summary (name, index, arn matches, status) was {got!r}; expected "
            f"{(want['name'], want['index'], True, 'COMPLETED')!r}"
        )
        assert row["createdAt"] <= row["updatedAt"], (
            f"summary updatedAt {row['updatedAt']!r} precedes createdAt {row['createdAt']!r}"
        )

    whole = sorted(r["ingestionJobId"] for r in _paged(caller, cid, None))
    assert whole == sorted(started), f"the unpaged listing held {len(whole)} job(s), expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
