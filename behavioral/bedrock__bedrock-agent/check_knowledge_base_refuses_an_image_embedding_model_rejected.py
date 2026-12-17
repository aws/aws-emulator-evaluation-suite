"""knowledge-base-refuses-an-image-embedding-model-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "knowledge-base-refuses-an-image-embedding-model-rejected"
GROUP = "knowledge-base-embedding"
SERVICES = ["bedrock", "bedrock-agent"]

_TEXT_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _embedding_model_arn(bedrock, model_id: str) -> str:
    """The catalog ARN of ``model_id``, which the catalog must list as an embedding model."""
    details = bedrock.get_foundation_model(modelIdentifier=model_id)["modelDetails"]
    assert details["modelId"] == model_id, f"catalog answered for {details['modelId']!r}"
    assert details["outputModalities"] == ["EMBEDDING"], (
        f"{model_id} output modalities {details['outputModalities']!r}, expected ['EMBEDDING']"
    )
    return details["modelArn"]


def _vector_index(ctx, partition: str) -> tuple[str, str]:
    """A fresh S3 vector bucket and index; returns (bucket ARN, index ARN)."""
    s3v = ctx.client("s3vectors")
    vbucket = ctx.unique_name("sim2real-xsvc-kbvec-").lower()
    s3v.create_vector_bucket(vectorBucketName=vbucket)
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_vector_bucket(vectorBucketName=vbucket), "NotFoundException"
    ))
    s3v.create_index(
        vectorBucketName=vbucket, indexName="passages", dataType="float32",
        dimension=_DIMENSION, distanceMetric="cosine",
        metadataConfiguration={"nonFilterableMetadataKeys": ["AMAZON_BEDROCK_TEXT"]},
    )
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=vbucket, indexName="passages"),
        "NotFoundException",
    ))
    bucket_arn = f"arn:{partition}:s3vectors:{ctx.region}:{ctx.account}:bucket/{vbucket}"
    return bucket_arn, f"{bucket_arn}/index/passages"


def _service_role(ctx, iam, partition: str, statements: list) -> str:
    """A role only Bedrock knowledge bases of this account may assume, with an inline policy."""
    name = ctx.unique_name("sim2real-xsvc-kbrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": ctx.account},
            "ArnLike": {"aws:SourceArn":
                        f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:knowledge-base/*"},
        },
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="kb-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="kb-access"), "NoSuchEntity"
    ))
    return arn


def _delete_kb(agent, kb_id: str) -> None:
    """Delete the knowledge base and wait until it is gone, before its index and role go."""
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("knowledge base still present 40 s after its delete")


def _kb_request(ctx, name: str, role_arn: str, model_arn: str, store: tuple) -> dict:
    return {
        "name": name,
        "roleArn": role_arn,
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {"embeddingModelArn": model_arn},
        },
        "storageConfiguration": {
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"vectorBucketArn": store[0], "indexArn": store[1]},
        },
        "tags": {"sim2real": CHECK},
    }


def _create_active_kb(ctx, agent, request: dict) -> str:
    """Create the knowledge base, retrying while its new role propagates; wait for ACTIVE."""
    for attempt in range(8):
        try:
            kb = agent.create_knowledge_base(**request)["knowledgeBase"]
            break
        except ClientError as exc:
            # a just-created role is not yet assumable, or not yet usable at the vector store
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda k=kb_id: _delete_kb(agent, k))
    deadline = time.monotonic() + 180
    while kb["status"] != "ACTIVE":
        assert kb["status"] != "FAILED", f"knowledge base FAILED: {kb.get('failureReasons')!r}"
        assert time.monotonic() < deadline, f"knowledge base never ACTIVE; last {kb['status']!r}"
        time.sleep(2)
        kb = agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
    return kb_id


def _kb_names(agent) -> set:
    names = set()
    for page in agent.get_paginator("list_knowledge_bases").paginate():
        names.update(k["name"] for k in page["knowledgeBaseSummaries"])
    return names


_IMAGE_EMBEDDER = "amazon.titan-embed-image-v1"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming the reply."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A knowledge base embeds only with a supported text embedding model: a model the Bedrock
    catalog lists as an embedding model but that the knowledge base does not support is refused
    at create, while the same request with a supported text embedder is accepted.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/knowledge-base-supported.html
    """
    bedrock = ctx.client("bedrock")
    agent = ctx.client("bedrock-agent")
    iam = ctx.client("iam")
    partition = iam.meta.partition

    text_arn = _embedding_model_arn(bedrock, _TEXT_EMBEDDER)
    image_arn = _embedding_model_arn(bedrock, _IMAGE_EMBEDDER)
    store = _vector_index(ctx, partition)
    role_arn = _service_role(ctx, iam, partition, [
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": [text_arn, image_arn]},
        {"Effect": "Allow",
         "Action": ["s3vectors:GetIndex", "s3vectors:QueryVectors", "s3vectors:PutVectors",
                    "s3vectors:GetVectors", "s3vectors:DeleteVectors"],
         "Resource": store[1]},
    ])

    control = ctx.unique_name("sim2real-xsvc-kbtext-")
    kb_id = _create_active_kb(ctx, agent, _kb_request(ctx, control, role_arn, text_arn, store))
    stored = agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
    held = stored["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"]
    assert held["embeddingModelArn"] == text_arn, f"control holds {held!r}"

    refused = ctx.unique_name("sim2real-xsvc-kbimage-")
    request = _kb_request(ctx, refused, role_arn, image_arn, store)

    def _create():
        kb = agent.create_knowledge_base(**request)["knowledgeBase"]
        ctx.on_cleanup(lambda k=kb["knowledgeBaseId"]: _delete_kb(agent, k))
        return kb

    code, message = _refusal(_create)
    assert code == "ValidationException", f"refusal code {code!r}, expected 'ValidationException'"
    assert (message.startswith("The specified embedding model ")
            and message.endswith(" is not supported.")), f"refusal message {message!r}"
    assert image_arn in message, "the refusal does not name the refused embedding model"
    names = _kb_names(agent)
    assert refused not in names, "the refused knowledge base was created anyway"
    assert control in names, "the accepted control knowledge base is missing from the listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
