"""retrieve-unissued-next-token-answers-as-the-tokenless-query."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-unissued-next-token-answers-as-the-tokenless-query"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024
_FORGED_TOKEN = "cGFnZS10d28" + "x" * 28
_QUERY = {"text": "which colour is the harbour lighthouse"}
_PASSAGES = {
    "lighthouse": "The harbour lighthouse is painted red with a single white band.",
    "bakery": "The bakery on the quay opens at six and sells rye loaves.",
    "ferry": "The ferry to the island leaves every forty minutes in summer.",
}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Retrieve given a nextToken the service never issued answers exactly as the same query without
    one: the stored passages it matches, with no nextToken, instead of refusing the token.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_Retrieve.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-permissions.html
    """
    iam = ctx.client("iam")
    vectors = ctx.client("s3vectors")
    agent = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")

    bucket = ctx.unique_name("sim2real-rtok-")[:63].lower()
    vectors.create_vector_bucket(vectorBucketName=bucket)
    ctx.on_cleanup(_teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=bucket),
                             "NotFoundException"))
    index = "kb-index"
    vectors.create_index(
        vectorBucketName=bucket, indexName=index, dataType="float32", dimension=_DIMENSION,
        distanceMetric="cosine",
        metadataConfiguration={"nonFilterableMetadataKeys": ["AMAZON_BEDROCK_TEXT",
                                                             "AMAZON_BEDROCK_METADATA"]},
    )
    ctx.on_cleanup(_teardown(lambda: vectors.delete_index(vectorBucketName=bucket, indexName=index),
                             "NotFoundException"))
    index_arn = vectors.get_index(vectorBucketName=bucket, indexName=index)["index"]["indexArn"]

    # The chunks go straight into the index, embedded with the knowledge base's own model.
    embed = ctx.client("bedrock-runtime")
    chunks = {}
    for key, text in _PASSAGES.items():
        body = embed.invoke_model(modelId=_EMBEDDER, body=json.dumps(
            {"inputText": text, "dimensions": _DIMENSION, "normalize": True}))["body"].read()
        chunks[key] = (text, json.loads(body)["embedding"])
    vectors.put_vectors(vectorBucketName=bucket, indexName=index, vectors=[
        {"key": key, "data": {"float32": vec},
         "metadata": {"AMAZON_BEDROCK_TEXT": text}}
        for key, (text, vec) in chunks.items()])

    role_name = ctx.unique_name("sim2real-rtok-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    embedder_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="kb-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": embedder_arn},
                {"Effect": "Allow",
                 "Action": ["s3vectors:PutVectors", "s3vectors:GetVectors",
                            "s3vectors:DeleteVectors", "s3vectors:QueryVectors",
                            "s3vectors:GetIndex"],
                 "Resource": index_arn},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access"), "NoSuchEntity"))

    kb_id = _until_role_usable(lambda: agent.create_knowledge_base(
        name=ctx.unique_name("sim2real-rtok-kb-"),
        roleArn=role_arn,
        knowledgeBaseConfiguration={"type": "VECTOR",
                                    "vectorKnowledgeBaseConfiguration":
                                        {"embeddingModelArn": embedder_arn}},
        storageConfiguration={"type": "S3_VECTORS",
                              "s3VectorsConfiguration": {"indexArn": index_arn}},
        tags={"sim2real": CHECK},
    ))["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(lambda: _delete_knowledge_base(agent, kb_id))
    status = _poll(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
                   lambda s: s in ("ACTIVE", "FAILED"), "the knowledge base to settle")
    assert status == "ACTIVE", f"the knowledge base should become ACTIVE; it is {status!r}"

    # Positive control: the same query without a token is answered.
    before = _until_role_usable(lambda: rt.retrieve(knowledgeBaseId=kb_id, retrievalQuery=_QUERY))
    texts = sorted(r["content"]["text"] for r in before["retrievalResults"])
    assert texts == sorted(_PASSAGES.values()), (
        f"Retrieve should return the three stored passages; got {texts!r}"
    )

    assert "nextToken" not in before, f"three passages should fit one answer: {before!r}"
    nearest = before["retrievalResults"][0]["content"]["text"]
    assert nearest == _PASSAGES["lighthouse"], (
        f"the lighthouse passage should rank first for a lighthouse question; first was {nearest!r}"
    )

    forged = rt.retrieve(knowledgeBaseId=kb_id, retrievalQuery=_QUERY, nextToken=_FORGED_TOKEN)
    assert "nextToken" not in forged, f"the forged-token answer carried a nextToken: {forged!r}"
    forged_texts = sorted(r["content"]["text"] for r in forged["retrievalResults"])
    assert forged_texts == texts, (
        f"a forged nextToken should be answered like the token-less query {texts!r}; got "
        f"{forged_texts!r}"
    )

    # The answer to the token-less query is the same after the forged-token call.
    after = rt.retrieve(knowledgeBaseId=kb_id, retrievalQuery=_QUERY)
    after_texts = sorted(r["content"]["text"] for r in after["retrievalResults"])
    assert after_texts == texts, f"the token-less answer changed from {texts!r} to {after_texts!r}"


def _poll(read, done, what: str, attempts: int = 60):
    """Read until ``done`` holds; raises naming ``what`` and the last value otherwise."""
    value = None
    for i in range(attempts):
        value = read()
        if done(value):
            return value
        time.sleep(min(2.0, 0.5 * (i + 1)))
    raise AssertionError(f"gave up waiting for {what}; last value {value!r}")


def _until_role_usable(call, attempts: int = 10):
    """Retry a call while a new service role is still propagating, with backoff."""
    for i in range(attempts):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or i == attempts - 1:
                raise
            time.sleep(min(2.0 * (i + 1), 10.0))
    raise AssertionError("unreachable")


def _delete_knowledge_base(agent, kb_id: str) -> None:
    """Delete the knowledge base and wait until it is gone, so its role and index outlive it."""
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for i in range(60):
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2.0, 0.5 * (i + 1)))
    raise AssertionError(f"knowledge base {kb_id!r} still readable after its delete")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any error but the resource's not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
