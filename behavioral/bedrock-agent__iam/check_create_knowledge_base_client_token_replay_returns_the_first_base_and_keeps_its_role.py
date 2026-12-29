"""create-knowledge-base-client-token-replay-returns-the-first-base-and-keeps-its-role."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-knowledge-base-client-token-replay-returns-the-first-base-and-keeps-its-role"
GROUP = "cross-service"
SERVICES = ["bedrock-agent", "iam"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn):
    """``("ok", result)`` or ``("error", code, message)`` for one call."""
    try:
        return ("ok", fn())
    except ClientError as exc:
        return ("error", exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(wanted, left - 60.0))


def _wait_until(ctx, read, done, what: str, wanted_s: float):
    """Read until ``done(value)``; the deadline raises naming the last value."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not settle in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _store(ctx, partition: str) -> dict:
    vectors = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-xsvc-kbtok-").lower()[:63]
    vectors.create_vector_bucket(vectorBucketName=bucket)
    ctx.on_cleanup(
        _teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=bucket), "NotFoundException")
    )
    vectors.create_index(vectorBucketName=bucket, indexName="chunks", dataType="float32",
                         dimension=_DIMENSION, distanceMetric="euclidean")
    ctx.on_cleanup(
        _teardown(lambda: vectors.delete_index(vectorBucketName=bucket, indexName="chunks"),
                  "NotFoundException")
    )
    arn = f"arn:{partition}:s3vectors:{ctx.region}:{ctx.account}:bucket/{bucket}"
    return {"bucket_arn": arn, "index_arn": f"{arn}/index/chunks"}


def _role(ctx, iam, partition: str, label: str, store: dict, model_arn: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-kbtok-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
            {"Effect": "Allow",
             "Action": ["s3vectors:GetIndex", "s3vectors:PutVectors", "s3vectors:GetVectors",
                        "s3vectors:QueryVectors", "s3vectors:DeleteVectors"],
             "Resource": [store["bucket_arn"], store["index_arn"]]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="store", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="store"), "NoSuchEntity")
    )
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN {arn!r} is not this account's role {name!r}"
    )
    return arn


def _kb_ids_named(agent, name: str) -> list:
    ids, token = [], None
    while True:
        page = agent.list_knowledge_bases(**({"nextToken": token} if token else {}))
        ids += [kb["knowledgeBaseId"] for kb in page["knowledgeBaseSummaries"] if kb["name"] == name]
        token = page.get("nextToken")
        if not token:
            return ids


def _delete_kb(ctx, agent, kb_id: str) -> None:
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def gone() -> bool:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_until(ctx, gone, bool, f"deletion of knowledge base {kb_id}", 300.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CreateKnowledgeBase replayed with its clientToken returns the same knowledge base and
    ignores a changed roleArn, so one base exists bound to its first role; a tokenless create of
    the same name is refused with ConflictException.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_CreateKnowledgeBase.html
    """
    iam, agent = ctx.client("iam"), ctx.client("bedrock-agent")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    model_arn = f"arn:{partition}:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"
    store = _store(ctx, partition)
    first_role = _role(ctx, iam, partition, "a", store, model_arn)
    other_role = _role(ctx, iam, partition, "b", store, model_arn)

    name = ctx.unique_name("sim2real-xsvc-kbtok-")[:100]
    token = f"replay-{uuid.uuid4().hex}"
    config = {
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {"embeddingModelArn": model_arn},
        },
        "storageConfiguration": {
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"vectorBucketArn": store["bucket_arn"],
                                       "indexArn": store["index_arn"]},
        },
        "tags": {"sim2real": CHECK},
    }

    def create(role_arn: str, **extra):
        return agent.create_knowledge_base(name=name, roleArn=role_arn, **config, **extra)

    def keep(outcome) -> None:
        """Register the delete of any base an outcome created, so a wrong answer cannot leak."""
        if outcome[0] == "ok":
            ctx.on_cleanup(lambda k=outcome[1]["knowledgeBase"]["knowledgeBaseId"]:
                           _delete_kb(ctx, agent, k))

    first = None
    pause = 2.0
    for attempt in range(10):
        first = _outcome(lambda: create(first_role, clientToken=token))
        keep(first)
        if first[0] == "ok":
            break
        # A role created moments ago is refused until IAM has propagated it.
        if first[1] not in ("AccessDeniedException", "ValidationException") or attempt == 9:
            raise AssertionError(f"CreateKnowledgeBase with the first role was refused: {first!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    kb = first[1]["knowledgeBase"]
    kb_id = kb["knowledgeBaseId"]
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", kb_id), f"knowledge base id {kb_id!r} off its pattern"
    assert kb["roleArn"] == first_role and kb["name"] == name, (
        f"the created base echoes role match={kb['roleArn'] == first_role}, name {kb['name']!r}"
    )

    replay = _outcome(lambda: create(first_role, clientToken=token))
    if replay[0] == "ok" and replay[1]["knowledgeBase"]["knowledgeBaseId"] != kb_id:
        keep(replay)
    assert replay[0] == "ok", f"the identical replay must succeed, got {replay!r}"
    assert replay[1]["knowledgeBase"]["knowledgeBaseId"] == kb_id, (
        f"the identical replay must answer the first base {kb_id!r}, got "
        f"{replay[1]['knowledgeBase']['knowledgeBaseId']!r}"
    )

    changed = _outcome(lambda: create(other_role, clientToken=token))
    if changed[0] == "ok" and changed[1]["knowledgeBase"]["knowledgeBaseId"] != kb_id:
        keep(changed)
    assert changed[0] == "ok", f"the token replayed with another role must succeed, got {changed!r}"
    answered = changed[1]["knowledgeBase"]
    assert answered["knowledgeBaseId"] == kb_id, (
        f"the token replayed with another role must answer the first base {kb_id!r}, got "
        f"{answered['knowledgeBaseId']!r}"
    )
    assert answered["roleArn"] == first_role, (
        f"the replay must not take the other role: answered role is the first "
        f"{answered['roleArn'] == first_role}, the other {answered['roleArn'] == other_role}"
    )

    stored = _wait_until(
        ctx, lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda v: v["status"] in ("ACTIVE", "FAILED"), f"knowledge base {kb_id}", 240.0)
    assert stored["status"] == "ACTIVE", f"the base settled {stored['status']!r}, expected ACTIVE"
    assert stored["roleArn"] == first_role, (
        f"the stored base must keep its first role: first {stored['roleArn'] == first_role}, "
        f"other {stored['roleArn'] == other_role}"
    )

    ids = _wait_until(ctx, lambda: _kb_ids_named(agent, name), lambda v: kb_id in v,
                      f"knowledge base {kb_id} in ListKnowledgeBases", 120.0)
    assert ids == [kb_id], f"exactly one base may carry the name after the replays, got {ids!r}"

    fresh = _outcome(lambda: create(first_role))
    keep(fresh)
    expected = ("error", "ConflictException", f"KnowledgeBase with name {name} already exists.")
    assert fresh == expected, f"a tokenless create of the same name: expected {expected!r}, got {fresh!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
