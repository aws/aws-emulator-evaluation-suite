"""agentic-retrieve-stream-vector-knowledge-base-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-vector-knowledge-base-rejected"
GROUP = "agentic-retrieval"
SERVICES = ["bedrock-agent-runtime"]

_EMBED_MODEL = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024
_QUESTION = "Which pier does the evening ferry leave from?"
_KB_ID = re.compile(r"[0-9A-Za-z]{10}")


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the time the check has left less ``reserve_s``, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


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


def _outcome(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets, raised or in its event stream."""
    try:
        resp = fn()
        events = list(resp["stream"])
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    for event in events:
        for key, body in event.items():
            if key.endswith("Exception"):
                return key, body.get("message", "")
    raise AssertionError(f"expected a refusal, but the stream completed: {events!r}")


def _kb_role(ctx, iam, vector_bucket_arn: str) -> str:
    name = ctx.unique_name("sim2real-agrkb-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn.startswith(f"arn:aws:iam::{ctx.account}:role/"), "role ARN is not an IAM role ARN"
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBED_MODEL}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3vectors:GetIndex", "s3vectors:QueryVectors", "s3vectors:GetVectors",
                           "s3vectors:PutVectors", "s3vectors:DeleteVectors"],
                "Resource": [vector_bucket_arn, f"{vector_bucket_arn}/index/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="kb-store", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="kb-store"),
                  "NoSuchEntity")
    )
    return arn


def _delete_kb(agent, kb_id: str) -> None:
    """Delete the knowledge base and wait until it is gone, so its store and role outlive it."""
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 40.0
    while time.monotonic() < deadline:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("knowledge base still present 40s after DeleteKnowledgeBase")


def _create_kb(ctx, agent, role_arn: str, bucket_arn: str, index_arn: str) -> str:
    """CreateKnowledgeBase, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-agrkb-"),
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn": (
                            f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBED_MODEL}"
                        )
                    },
                },
                storageConfiguration={
                    "type": "S3_VECTORS",
                    "s3VectorsConfiguration": {"vectorBucketArn": bucket_arn, "indexArn": index_arn},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Agentic retrieval over a vector knowledge base is refused, while a plain Retrieve over the
    same active knowledge base succeeds.
    """
    iam = ctx.client("iam")
    s3v = ctx.client("s3vectors")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    vbucket = ctx.unique_name("sim2real-agrkb-").lower()
    s3v.create_vector_bucket(vectorBucketName=vbucket)
    ctx.on_cleanup(
        _teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=vbucket), "NotFoundException")
    )
    bucket_arn = s3v.get_vector_bucket(vectorBucketName=vbucket)["vectorBucket"]["vectorBucketArn"]
    assert bucket_arn.startswith(f"arn:aws:s3vectors:{ctx.region}:{ctx.account}:bucket/"), (
        "vector bucket ARN is not an s3vectors bucket ARN in this account and Region"
    )
    index = "ferry-notes"
    s3v.create_index(
        vectorBucketName=vbucket, indexName=index, dataType="float32",
        dimension=_DIMENSION, distanceMetric="cosine",
    )
    ctx.on_cleanup(
        _teardown(lambda: s3v.delete_index(vectorBucketName=vbucket, indexName=index),
                  "NotFoundException")
    )
    index_arn = s3v.get_index(vectorBucketName=vbucket, indexName=index)["index"]["indexArn"]
    assert index_arn.startswith(f"{bucket_arn}/index/"), "index ARN is not under its vector bucket"

    role_arn = _kb_role(ctx, iam, bucket_arn)
    kb_id = _create_kb(ctx, agent, role_arn, bucket_arn, index_arn)
    ctx.on_cleanup(lambda: _delete_kb(agent, kb_id))
    assert _KB_ID.fullmatch(kb_id), f"knowledge base id is {len(kb_id)} chars, not 10 alphanumerics"
    deadline = time.monotonic() + _budget(ctx, 180.0, 120.0)
    while True:
        status = agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
        if status != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "ACTIVE", f"knowledge base status was {status!r}, expected 'ACTIVE'"

    control = runtime.retrieve(knowledgeBaseId=kb_id, retrievalQuery={"text": _QUESTION})
    assert control["retrievalResults"] == [], (
        f"Retrieve over the empty knowledge base returned {control['retrievalResults']!r}"
    )

    code, message = _outcome(
        lambda: runtime.agentic_retrieve_stream(
            messages=[{"role": "user", "content": {"text": _QUESTION}}],
            retrievers=[{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
            agenticRetrieveConfiguration={"maxAgentIteration": 1},
        )
    )
    # The message names the refused knowledge base; compare it with that id normalised out.
    shown = message.replace(kb_id, "<knowledge-base-id>")
    assert (code, shown) == (
        "ValidationException",
        "Knowledge Base with id <knowledge-base-id> is not supported for AgenticRetrieveStream",
    ), f"agentic retrieval over the vector knowledge base gave {code!r}: {shown!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
