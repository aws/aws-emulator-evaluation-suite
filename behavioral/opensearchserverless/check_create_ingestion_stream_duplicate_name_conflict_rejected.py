"""create-ingestion-stream-duplicate-name-conflict-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-ingestion-stream-duplicate-name-conflict-rejected"
GROUP = "ingestion-streams"
SERVICES = ["opensearchserverless"]

_COLLECTION_WAIT_S = 900.0
_ID = re.compile(r"^[a-z0-9]{3,40}$")
_STREAM_ID = re.compile(r"^[a-z0-9]{20,64}$")


def _lower_name(ctx, stem: str, limit: int) -> str:
    """A unique name in lower case, hyphenated, starting with a letter."""
    raw = ctx.unique_name(stem).lower()
    return re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9-]+", "-", raw))[:limit].strip("-")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ready, *, budget_s: float, what: str):
    """Repeat ``read`` until ``ready`` holds; raise with the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    gap = 2.0
    while True:
        got = read()
        if ready(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {got!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    left = 2400.0 if left is None else left
    return max(30.0, min(want, left - 240.0))


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted one raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _coll(osc, cid: str) -> dict:
    hit = osc.batch_get_collection(ids=[cid]).get("collectionDetails") or []
    return hit[0] if hit else {"status": "ABSENT"}


def _remove_collection(ctx, osc, cid: str) -> None:
    _teardown(lambda: osc.delete_collection(id=cid), "ResourceNotFoundException")()
    _until(lambda: _coll(osc, cid), lambda c: c["status"] == "ABSENT",
           budget_s=_budget(ctx, 600.0), what=f"collection {cid} removed")


def _read_stream(osc, cid: str, sid: str) -> dict:
    try:
        return osc.get_ingestion_stream(collectionId=cid, ingestionStreamId=sid)[
            "ingestionStreamDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ABSENT"}
        raise


def _remove_stream(ctx, osc, cid: str, sid: str) -> None:
    _teardown(lambda: osc.delete_ingestion_stream(collectionId=cid, ingestionStreamId=sid),
              "ResourceNotFoundException")()
    _until(lambda: _read_stream(osc, cid, sid), lambda s: s["status"] in ("DELETED", "ABSENT"),
           budget_s=_budget(ctx, 600.0), what=f"stream {sid} deleted")


def _remove_role(iam, role: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-queue"),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _streams_named(osc, cid: str, name: str) -> list:
    found, token = [], None
    while True:
        page = osc.list_ingestion_streams(collectionId=cid, **({"nextToken": token} if token else {}))
        found += [s for s in page.get("ingestionStreamSummaries") or []
                  if s.get("ingestionStreamName") == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stream under a name an existing stream holds, deleted or not, is refused with
    ConflictException and leaves the first stream as it was, while a free name is accepted.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/ServerlessAPIReference/API_CreateIngestionStream.html
    """
    osc = ctx.client("opensearchserverless")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    labels = [{"key": "sim2real", "value": CHECK}]

    coll_name = _lower_name(ctx, "sim2real-dupc-", 32)
    enc = _lower_name(ctx, "sim2real-dupenc-", 32)
    osc.create_security_policy(type="encryption", name=enc, policy=json.dumps({
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}],
        "AWSOwnedKey": True}))
    ctx.on_cleanup(_teardown(lambda: osc.delete_security_policy(type="encryption", name=enc),
                             "ResourceNotFoundException"))

    queue_name = _lower_name(ctx, "sim2real-dupq-", 80)
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert queue_arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue_name}", (
        f"queue ARN has an unexpected form: {queue_arn!r}")

    group = osc.create_collection_group(
        name=_lower_name(ctx, "sim2real-dupg-", 32), generation="NEXTGEN",
        standbyReplicas="ENABLED", tags=labels,
        capacityLimits={"minIndexingCapacityInOCU": 0, "maxIndexingCapacityInOCU": 2,
                        "minSearchCapacityInOCU": 0, "maxSearchCapacityInOCU": 2},
    )["createCollectionGroupDetail"]
    ctx.on_cleanup(_teardown(lambda gid=group["id"]: osc.delete_collection_group(id=gid),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(group["id"]), f"group id shape is off ({len(group['id'])} chars)"

    cid = osc.create_collection(name=coll_name, type="SEARCH", tags=labels,
                                collectionGroupName=group["name"])["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _remove_collection(ctx, osc, cid))
    assert _ID.fullmatch(cid), f"collection id shape is off ({len(cid)} chars)"
    coll = _until(lambda: _coll(osc, cid), lambda c: c["status"] in ("ACTIVE", "FAILED"),
                  budget_s=_budget(ctx, _COLLECTION_WAIT_S), what=f"collection {cid} ACTIVE")
    assert coll["status"] == "ACTIVE", f"collection ended {coll['status']!r}"
    coll_arn = coll["arn"]

    role = _lower_name(ctx, "sim2real-duprole-", 64)
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow",
                                       "Principal": {"Service": "aoss.amazonaws.com"},
                                       "Action": "sts:AssumeRole",
                                       "Condition": {"ArnLike": {
                                           "aws:SourceArn": f"{coll_arn}/ingestion-stream/*"}}}]}),
                               )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    iam.put_role_policy(RoleName=role, PolicyName="read-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": queue_arn,
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueUrl",
                        "sqs:GetQueueAttributes"]},
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": coll_arn}]}))

    taken = _lower_name(ctx, "sim2real-dups-", 32)
    source = {"s3": {"sqsArn": queue_arn}}

    def create(name: str, index: str):
        return osc.create_ingestion_stream(collectionId=cid, ingestionStreamName=name,
                                           indexName=index, source=source, roleArn=role_arn,
                                           tags=labels)["ingestionStreamDetail"]

    first = None
    for attempt in range(10):
        try:
            first = create(taken, "parcels")
            break
        except ClientError as exc:
            # The new role may not yet be visible to the service that is handed it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    first_id = first["ingestionStreamId"]
    ctx.on_cleanup(lambda: _remove_stream(ctx, osc, cid, first_id))
    assert _STREAM_ID.fullmatch(first_id), f"stream id shape is off ({len(first_id)} chars)"
    up = _until(lambda: _read_stream(osc, cid, first_id),
                lambda s: s["status"] in ("ACTIVE", "CREATE_FAILED", "ABSENT"),
                budget_s=_budget(ctx, 600.0), what=f"stream {first_id} ACTIVE")
    assert up["status"] == "ACTIVE", f"first stream ended {up['status']!r}"

    held = f"An ingestion named '{taken}' already exists in account '{ctx.account}'."
    # The would-be stream's delete is registered first, so an unexpected accept cannot leak it.
    dup_ids: list = []
    ctx.on_cleanup(lambda: [_remove_stream(ctx, osc, cid, d) for d in dup_ids])

    def create_duplicate():
        made = create(taken, "returns")
        dup_ids.append(made["ingestionStreamId"])
        return made

    code, message = _refusal(create_duplicate)
    assert (code, message) == ("ConflictException", held), (
        f"a second stream named like the first gave {code!r}: {message!r}")
    named = _until(lambda: _streams_named(osc, cid, taken), lambda n: len(n) >= 1,
                   budget_s=_budget(ctx, 120.0), what="the first stream listing under its name")
    assert [(n["ingestionStreamId"], n["indexName"]) for n in named] == [(first_id, "parcels")], (
        f"the collection should list only the first stream under that name, got {named!r}")
    kept = _read_stream(osc, cid, first_id)
    assert (kept["status"], kept["indexName"]) == ("ACTIVE", "parcels"), (
        f"the refused create changed the first stream: {kept['status']!r}, {kept['indexName']!r}")

    # Legal neighbour: the same request under a free name is accepted.
    free = _lower_name(ctx, "sim2real-dupo-", 32)
    other = create(free, "returns")
    ctx.on_cleanup(lambda o=other["ingestionStreamId"]: _remove_stream(ctx, osc, cid, o))
    assert _STREAM_ID.fullmatch(other["ingestionStreamId"]) and other["ingestionStreamName"] == free, (
        f"the free-name stream came back as {other!r}")
    ready = _until(lambda: _read_stream(osc, cid, other["ingestionStreamId"]),
                   lambda s: s["status"] in ("ACTIVE", "CREATE_FAILED", "ABSENT"),
                   budget_s=_budget(ctx, 600.0), what="the free-name stream ACTIVE")
    assert ready["status"] == "ACTIVE", f"the free-name stream ended {ready['status']!r}"

    # A deleted stream keeps its name: the same create is still refused once it reads DELETED.
    _remove_stream(ctx, osc, cid, first_id)
    gone = _read_stream(osc, cid, first_id)
    assert gone["status"] == "DELETED", f"the deleted stream reads {gone['status']!r}"
    code, message = _refusal(create_duplicate)
    assert (code, message) == ("ConflictException", held), (
        f"reusing a deleted stream's name gave {code!r}: {message!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
