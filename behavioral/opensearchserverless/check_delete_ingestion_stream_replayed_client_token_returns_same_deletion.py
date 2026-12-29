"""delete-ingestion-stream-replayed-client-token-returns-same-deletion."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-ingestion-stream-replayed-client-token-returns-same-deletion"
GROUP = "idempotency"
SERVICES = ["opensearchserverless"]

_INDEX = "arrivals"
_STREAM_ID = re.compile(r"^[a-z0-9]{20,64}$")
_COLLECTION_ID = re.compile(r"[a-z0-9]{3,40}")


def _short(ctx, prefix: str, limit: int = 32) -> str:
    """A unique lowercase name of letters, digits and single hyphens, at most ``limit`` long."""
    raw = re.sub(r"[^a-z0-9-]+", "-", ctx.unique_name(prefix).lower())
    return re.sub(r"-{2,}", "-", raw)[:limit].rstrip("-")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 300.0))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last read when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _quiet(undo, *not_found: str):
    """A teardown that treats only the resource's own not-found codes as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _collection_status(aoss, cid: str) -> str:
    rows = aoss.batch_get_collection(ids=[cid]).get("collectionDetails") or []
    return rows[0]["status"] if rows else "GONE"


def _stream_status(aoss, cid: str, sid: str) -> str:
    try:
        return aoss.get_ingestion_stream(collectionId=cid, ingestionStreamId=sid)[
            "ingestionStreamDetail"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DeleteIngestionStream replayed with its clientToken, or sent with a new one while the stream
    is deleting, answers the first deletion; once the stream reads DELETED the replay answers DELETED.
    """
    aoss = ctx.client("opensearchserverless")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    label = [{"key": "sim2real", "value": CHECK}]

    collection = _short(ctx, "sim2real-isdel")
    encryption = _short(ctx, "sim2real-isdelkey")
    aoss.create_security_policy(type="encryption", name=encryption, policy=json.dumps({
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{collection}"]}],
        "AWSOwnedKey": True}))
    ctx.on_cleanup(_quiet(lambda: aoss.delete_security_policy(type="encryption", name=encryption),
                          "ResourceNotFoundException"))
    group = aoss.create_collection_group(
        name=_short(ctx, "sim2real-isdelgrp"), generation="NEXTGEN", standbyReplicas="ENABLED",
        capacityLimits={"minIndexingCapacityInOCU": 0, "maxIndexingCapacityInOCU": 2,
                        "minSearchCapacityInOCU": 0, "maxSearchCapacityInOCU": 2},
        tags=label,
    )["createCollectionGroupDetail"]
    ctx.on_cleanup(_quiet(lambda gid=group["id"]: aoss.delete_collection_group(id=gid),
                          "ResourceNotFoundException"))
    cid = aoss.create_collection(name=collection, type="SEARCH", collectionGroupName=group["name"],
                                 tags=label)["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda c=cid: _drop_collection(aoss, c))
    assert _COLLECTION_ID.fullmatch(cid), (
        f"the collection id is {len(cid)} characters and does not match [a-z0-9]{{3,40}}"
    )

    queue_name = _short(ctx, "sim2real-isdelq", 80)
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_quiet(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                          "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    shaped = re.fullmatch(rf"arn:(aws[a-z-]*):sqs:{ctx.region}:{ctx.account}:{re.escape(queue_name)}",
                          queue_arn)
    assert shaped, "the queue ARN is not arn:<partition>:sqs:<region>:<account>:<queue name>"
    partition = shaped.group(1)

    role = _short(ctx, "sim2real-isdelrole", 64)
    collection_arn = f"arn:{partition}:aoss:{ctx.region}:{ctx.account}:collection/{cid}"
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "aoss.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"ArnLike": {"aws:SourceArn": f"{collection_arn}/ingestion-stream/*"}}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "the role ARN is not arn:<partition>:iam::<account>:role/<role name>"
    )
    iam.put_role_policy(RoleName=role, PolicyName="stream-reads", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": queue_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueUrl",
                        "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": collection_arn}]}))
    access = _short(ctx, "sim2real-isdelacc")
    aoss.create_access_policy(type="data", name=access, policy=json.dumps([{
        "Principal": [role_arn],
        "Rules": [{"ResourceType": "index", "Resource": [f"index/{collection}/{_INDEX}*"],
                   "Permission": ["aoss:CreateIndex", "aoss:DescribeIndex", "aoss:UpdateIndex",
                                  "aoss:WriteDocument"]}]}]))
    ctx.on_cleanup(_quiet(lambda: aoss.delete_access_policy(type="data", name=access),
                          "ResourceNotFoundException"))

    _poll(lambda: _collection_status(aoss, cid), lambda s: s == "ACTIVE",
          budget_s=_budget(ctx, 900.0), what="an ACTIVE collection")

    stream_name = _short(ctx, "sim2real-isdels")
    made = aoss.create_ingestion_stream(
        collectionId=cid, ingestionStreamName=stream_name, indexName=_INDEX, roleArn=role_arn,
        source={"s3": {"sqsArn": queue_arn}}, tags=label,
    )["ingestionStreamDetail"]
    sid = made["ingestionStreamId"]
    ctx.on_cleanup(lambda s=sid: _drop_stream(aoss, cid, s))
    assert _STREAM_ID.fullmatch(sid), f"the stream id is {len(sid)} characters, not [a-z0-9]{{20,64}}"

    _poll(lambda: _stream_status(aoss, cid, sid), lambda s: s == "ACTIVE",
          budget_s=_budget(ctx, 600.0), what="an ACTIVE ingestion stream")

    token = str(uuid.uuid4())
    first = aoss.delete_ingestion_stream(collectionId=cid, ingestionStreamId=sid,
                                         clientToken=token)
    first = {k: first[k] for k in ("collectionId", "ingestionStreamId", "ingestionStreamName",
                                   "status")}
    assert first == {"collectionId": cid, "ingestionStreamId": sid,
                     "ingestionStreamName": stream_name, "status": "DELETING"}, (
        f"the delete answered {first!r}"
    )
    replay = aoss.delete_ingestion_stream(collectionId=cid, ingestionStreamId=sid,
                                          clientToken=token)
    replay = {k: replay.get(k) for k in first}
    assert replay == first, f"the replayed delete answered {replay!r}, the first {first!r}"

    # A stream already deleting accepts a delete under any token and answers the same deletion.
    other = aoss.delete_ingestion_stream(collectionId=cid, ingestionStreamId=sid,
                                         clientToken=str(uuid.uuid4()))
    other = {k: other.get(k) for k in first}
    assert other == first, f"a delete under a new clientToken answered {other!r}, the first {first!r}"

    _poll(lambda: _stream_status(aoss, cid, sid), lambda s: s == "DELETED",
          budget_s=_budget(ctx, 600.0), what="a DELETED stream status")
    late = aoss.delete_ingestion_stream(collectionId=cid, ingestionStreamId=sid,
                                        clientToken=token)
    late = {k: late.get(k) for k in first}
    assert late == dict(first, status="DELETED"), (
        f"replaying the delete once the stream was deleted answered {late!r}"
    )


def _drop_stream(aoss, cid: str, sid: str) -> None:
    """Delete the stream once it has left CREATING, then wait until it no longer reads back."""
    status = _poll(lambda: _stream_status(aoss, cid, sid), lambda s: s != "CREATING",
                   budget_s=300.0, what="a deletable stream status")
    if status not in ("GONE", "DELETING", "DELETED"):
        _quiet(lambda: aoss.delete_ingestion_stream(collectionId=cid, ingestionStreamId=sid),
               "ResourceNotFoundException")()
    _poll(lambda: _stream_status(aoss, cid, sid), lambda s: s in ("GONE", "DELETED"),
          budget_s=300.0, what="the stream deleted")


def _drop_role(iam, role: str) -> None:
    _quiet(lambda: iam.delete_role_policy(RoleName=role, PolicyName="stream-reads"),
           "NoSuchEntity")()
    _quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_collection(aoss, cid: str) -> None:
    _quiet(lambda: aoss.delete_collection(id=cid), "ResourceNotFoundException")()
    _poll(lambda: _collection_status(aoss, cid), lambda s: s == "GONE",
          budget_s=600.0, what="the collection deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
