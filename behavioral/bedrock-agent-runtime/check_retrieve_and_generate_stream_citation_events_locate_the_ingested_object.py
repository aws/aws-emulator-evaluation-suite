"""retrieve-and-generate-stream-citation-events-locate-the-ingested-object."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-and-generate-stream-citation-events-locate-the-ingested-object"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_GENERATOR = "amazon.nova-lite-v1:0"
_DOC_KEY = "depot/harbor-notes.txt"
_PROMPT = (
    "Answer the user's question using only the search results below.\n"
    "$search_results$\n$output_format_instructions$\nQuestion: $query$"
)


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


def _wait_for(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause_s)


def _gone(read, not_found: str, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` until it raises ``not_found``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s}s after its delete")
        time.sleep(2.0)


def _knowledge_base(ctx, document: str) -> tuple[str, str]:
    """A vector knowledge base over one S3 text object, ingested; returns (kb id, object uri)."""
    s3, iam = ctx.client("s3"), ctx.client("iam")
    vectors, agent = ctx.client("s3vectors"), ctx.client("bedrock-agent")
    tag = [{"Key": "sim2real", "Value": CHECK[:250]}]

    role = ctx.unique_name("sim2real-kbsrc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bucket = ctx.unique_name("sim2real-kbsrc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key=_DOC_KEY, Body=document.encode("utf-8"),
                  ContentType="text/plain")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_DOC_KEY),
                             "NoSuchKey", "NoSuchBucket"))

    vbucket = ctx.unique_name("sim2real-kbvec-").lower()
    vectors.create_vector_bucket(vectorBucketName=vbucket)
    ctx.on_cleanup(_teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=vbucket),
                             "NotFoundException"))
    index = "passages"
    vectors.create_index(vectorBucketName=vbucket, indexName=index, dataType="float32",
                         dimension=1024, distanceMetric="cosine")
    ctx.on_cleanup(_teardown(
        lambda: vectors.delete_index(vectorBucketName=vbucket, indexName=index),
        "NotFoundException"))
    index_arn = vectors.get_index(vectorBucketName=vbucket, indexName=index)["index"]["indexArn"]

    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel",
             "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["s3vectors:PutVectors", "s3vectors:GetVectors", "s3vectors:DeleteVectors",
                        "s3vectors:QueryVectors", "s3vectors:GetIndex"],
             "Resource": index_arn},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="kb-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="kb-access"), "NoSuchEntity"))

    request = {
        "name": ctx.unique_name("sim2real-kb-"),
        "roleArn": role_arn,
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}",
            },
        },
        "storageConfiguration": {
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"indexArn": index_arn},
        },
        "tags": {"sim2real": CHECK[:250]},
    }
    kb_id = None
    for attempt in range(10):
        # A role seconds old may not yet be assumable by the service.
        try:
            kb_id = agent.create_knowledge_base(**request)["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))

    def _drop_kb(kid=kb_id) -> None:
        agent.delete_knowledge_base(knowledgeBaseId=kid)
        _gone(lambda: agent.get_knowledge_base(knowledgeBaseId=kid),
              "ResourceNotFoundException", "knowledge base")

    ctx.on_cleanup(_teardown(_drop_kb, "ResourceNotFoundException"))
    status = _wait_for(
        lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"), "knowledge base settled", 240)
    assert status == "ACTIVE", f"knowledge base settled as {status!r}"

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-kbds-"),
        dataDeletionPolicy="RETAIN",
        dataSourceConfiguration={"type": "S3",
                                 "s3Configuration": {"bucketArn": f"arn:aws:s3:::{bucket}"}},
    )["dataSource"]["dataSourceId"]

    def _drop_ds(did=ds_id) -> None:
        agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=did)
        _gone(lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=did),
              "ResourceNotFoundException", "data source")

    ctx.on_cleanup(_teardown(_drop_ds, "ResourceNotFoundException"))
    job = agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"]
    final = _wait_for(
        lambda: agent.get_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id,
                                        ingestionJobId=job["ingestionJobId"])["ingestionJob"],
        lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"), "ingestion finished", 600, 5.0)
    assert final["status"] == "COMPLETE", f"ingestion ended {final['status']!r}: {final!r}"
    return kb_id, f"s3://{bucket}/{_DOC_KEY}"


def _drain(stream) -> tuple[str, list[dict]]:
    """Concatenated output text and the citation events; other event types are not graded."""
    text, citations = [], []
    for event in stream:
        if "output" in event:
            text.append(event["output"]["text"])
        elif "citation" in event:
            citations.append(event["citation"])
    return "".join(text), citations


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """RetrieveAndGenerateStream streams citation events whose cited part appears in the streamed
    answer and whose references quote, and locate, the one object the knowledge base ingested.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_RetrieveAndGenerateStream.html
    """
    runtime = ctx.client("bedrock-agent-runtime")
    code = ctx.unique_name("QX").replace("-", "").upper()
    document = (
        "Harbor depot maintenance notes. "
        f"The gate passphrase for the north harbor depot is {code}. "
        "The south depot is closed for repairs until further notice."
    )
    kb_id, uri = _knowledge_base(ctx, document)
    config = {
        "type": "KNOWLEDGE_BASE",
        "knowledgeBaseConfiguration": {
            "knowledgeBaseId": kb_id,
            "modelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_GENERATOR}",
            "generationConfiguration": {
                "promptTemplate": {"textPromptTemplate": _PROMPT},
                "inferenceConfig": {"textInferenceConfig": {"temperature": 0.0, "maxTokens": 300}},
            },
        },
    }
    question = {"text": "What is the gate passphrase for the north harbor depot?"}

    resp = runtime.retrieve_and_generate_stream(
        input=question, retrieveAndGenerateConfiguration=config
    )
    answer, citations = _drain(resp["stream"])

    assert code in answer, f"the streamed answer does not carry the document's passphrase: {answer!r}"
    assert citations, f"no citation event arrived for a grounded answer {answer!r}"
    for i, citation in enumerate(citations):
        part = citation["generatedResponsePart"]["textResponsePart"]["text"]
        assert part and part in answer, (
            f"citation {i} cites {part!r}, which is not part of the streamed answer {answer!r}"
        )
        refs = citation["retrievedReferences"]
        assert refs, f"citation {i} carries no retrieved reference: {citation!r}"
        for ref in refs:
            located = ref["location"].get("s3Location", {}).get("uri")
            assert located == uri, f"citation {i} locates {ref['location']!r}, not the ingested object"
    quoted = " ".join(r["content"]["text"] for c in citations for r in c["retrievedReferences"])
    assert code in quoted, f"no reference quotes the passphrase sentence: {quoted!r}"

    # Retrieve, a separate read of the same index, serves the passage the citations quoted.
    hits = runtime.retrieve(knowledgeBaseId=kb_id, retrievalQuery=question)["retrievalResults"]
    served = [h for h in hits if h["location"].get("s3Location", {}).get("uri") == uri]
    assert served and any(code in h["content"]["text"] for h in served), (
        f"Retrieve returned {len(hits)} result(s), none carrying the cited passage: {hits!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
