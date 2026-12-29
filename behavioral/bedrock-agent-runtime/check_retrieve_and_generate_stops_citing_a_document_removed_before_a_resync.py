"""retrieve-and-generate-stops-citing-a-document-removed-before-a-resync."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-and-generate-stops-citing-a-document-removed-before-a-resync"
GROUP = "knowledge-base-sync"
SERVICES = ["bedrock-agent-runtime"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_GENERATOR = "amazon.nova-lite-v1:0"
_DIMENSION = 1024

_KB_READY_TIMEOUT_S = 240.0
_SOURCE_READY_TIMEOUT_S = 120.0
_SYNC_TIMEOUT_S = 600.0
_RESYNC_TIMEOUT_S = 600.0
_TEARDOWN_WAIT_S = 300.0

_QUESTION = "What is the activation phrase of each crew? List every crew you know about."


def _gone_on(undo, *missing):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _wait_for(read, done, *, limit_s, what):
    """Re-read until ``done(value)``; raises with the last value when ``limit_s`` runs out."""
    stop = time.monotonic() + limit_s
    value = read()
    while not done(value):
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {limit_s}s; last read {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _absent(read):
    """``read`` wrapped so ResourceNotFoundException reads as None (the resource is gone)."""

    def probe():
        try:
            return read()
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    return probe


def _drop_data_source(agent, kb_id, ds_id):
    """Let every sync finish, delete the data source and wait until it no longer reads back."""
    _wait_for(
        lambda: [
            j["status"]
            for j in agent.list_ingestion_jobs(knowledgeBaseId=kb_id, dataSourceId=ds_id)[
                "ingestionJobSummaries"
            ]
        ],
        lambda states: not {"STARTING", "IN_PROGRESS", "STOPPING"} & set(states),
        limit_s=_TEARDOWN_WAIT_S,
        what="every ingestion job terminal",
    )
    agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    _wait_for(
        _absent(lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)),
        lambda r: r is None,
        limit_s=_TEARDOWN_WAIT_S,
        what="data source deleted",
    )


def _drop_knowledge_base(agent, kb_id):
    agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    _wait_for(
        _absent(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)),
        lambda r: r is None,
        limit_s=_TEARDOWN_WAIT_S,
        what="knowledge base deleted",
    )


def _write_corpus(ctx, s3, docs):
    """One bucket holding a plain-text briefing per crew; returns the bucket and each key's URI."""
    bucket = ctx.unique_name("sim2real-resync-src-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone_on(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    uris = {}
    for crew, phrase in docs.items():
        key = f"{crew.lower()}.txt"
        body = f"Crew {crew} briefing. The activation phrase of crew {crew} is {phrase}."
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"))
        ctx.on_cleanup(_gone_on(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))
        uris[crew] = f"s3://{bucket}/{key}"
    return bucket, uris


def _vector_store(ctx, s3v):
    """A vector bucket and a float32 cosine index sized for the embedding model."""
    vbucket = ctx.unique_name("sim2real-resync-vb-").lower()
    s3v.create_vector_bucket(vectorBucketName=vbucket)
    ctx.on_cleanup(
        _gone_on(lambda: s3v.delete_vector_bucket(vectorBucketName=vbucket), "NotFoundException")
    )
    index = ctx.unique_name("sim2real-resync-ix-").lower()
    s3v.create_index(
        vectorBucketName=vbucket,
        indexName=index,
        dataType="float32",
        dimension=_DIMENSION,
        distanceMetric="cosine",
        metadataConfiguration={"nonFilterableMetadataKeys": ["AMAZON_BEDROCK_TEXT"]},
    )
    ctx.on_cleanup(
        _gone_on(
            lambda: s3v.delete_index(vectorBucketName=vbucket, indexName=index),
            "NotFoundException",
        )
    )
    vbucket_arn = s3v.get_vector_bucket(vectorBucketName=vbucket)["vectorBucket"]["vectorBucketArn"]
    index_arn = s3v.get_index(vectorBucketName=vbucket, indexName=index)["index"]["indexArn"]
    return vbucket_arn, index_arn


def _service_role(ctx, iam, bucket, index_arn):
    """A role Bedrock assumes to read the source bucket, embed, and write the one index."""
    name = ctx.unique_name("sim2real-resync-role-")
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
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": [
                    "s3vectors:PutVectors",
                    "s3vectors:GetVectors",
                    "s3vectors:DeleteVectors",
                    "s3vectors:QueryVectors",
                    "s3vectors:GetIndex",
                ],
                "Resource": index_arn,
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="kb-access", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _gone_on(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="kb-access"), "NoSuchEntity"
        )
    )
    return arn


def _knowledge_base(ctx, agent, role_arn, vbucket_arn, index_arn):
    """A vector knowledge base on the S3 Vectors index, created once Bedrock can assume the role."""
    request = {
        "name": ctx.unique_name("sim2real-resync-kb-"),
        "roleArn": role_arn,
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"
            },
        },
        "storageConfiguration": {
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"vectorBucketArn": vbucket_arn, "indexArn": index_arn},
        },
        "tags": {"sim2real": CHECK},
    }
    for attempt in range(10):
        try:
            kb_id = agent.create_knowledge_base(**request)["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as err:
            # A role a few seconds old may not be assumable by Bedrock yet.
            if err.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    ctx.on_cleanup(
        _gone_on(lambda: _drop_knowledge_base(agent, kb_id), "ResourceNotFoundException")
    )
    status = _wait_for(
        lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        limit_s=_KB_READY_TIMEOUT_S,
        what="knowledge base ACTIVE",
    )
    assert status == "ACTIVE", f"knowledge base settled in {status!r}, expected 'ACTIVE'"
    return kb_id


def _data_source(ctx, agent, kb_id, bucket):
    """An S3 data source over ``bucket``, AVAILABLE."""
    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-resync-ds-"),
        dataDeletionPolicy="RETAIN",
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": f"arn:aws:s3:::{bucket}"},
        },
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(
        _gone_on(lambda: _drop_data_source(agent, kb_id, ds_id), "ResourceNotFoundException")
    )
    status = _wait_for(
        lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"][
            "status"
        ],
        lambda s: s in ("AVAILABLE", "DELETE_UNSUCCESSFUL"),
        limit_s=_SOURCE_READY_TIMEOUT_S,
        what="data source AVAILABLE",
    )
    assert status == "AVAILABLE", f"data source settled in {status!r}, expected 'AVAILABLE'"
    return ds_id


def _sync(agent, kb_id, ds_id, limit_s):
    """Run one ingestion job to a terminal state; returns its statistics once COMPLETE."""
    job_id = agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)[
        "ingestionJob"
    ]["ingestionJobId"]
    job = _wait_for(
        lambda: agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"],
        lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"),
        limit_s=limit_s,
        what="ingestion job terminal",
    )
    assert job["status"] == "COMPLETE", (
        f"ingestion ended {job['status']!r} with reasons {job.get('failureReasons')!r}"
    )
    return job["statistics"]


def _grounding(answer):
    """The generated text and the set of source URIs its citations reference."""
    uris = {
        ref["location"]["s3Location"]["uri"]
        for citation in answer.get("citations", [])
        for ref in citation.get("retrievedReferences", [])
    }
    return answer["output"]["text"], uris


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """After a source object is deleted and the data source is synced again, RetrieveAndGenerate
    no longer retrieves, cites or quotes that document, while the remaining one still grounds answers.
    """
    s3 = ctx.client("s3")
    s3v = ctx.client("s3vectors")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")

    stamp = ctx.unique_name("p").replace("-", "").upper()
    docs = {"Kestrel": f"KESTREL{stamp}", "Heron": f"HERON{stamp}"}
    bucket, uris = _write_corpus(ctx, s3, docs)
    vbucket_arn, index_arn = _vector_store(ctx, s3v)
    role_arn = _service_role(ctx, iam, bucket, index_arn)
    kb_id = _knowledge_base(ctx, agent, role_arn, vbucket_arn, index_arn)
    ds_id = _data_source(ctx, agent, kb_id, bucket)
    first = _sync(agent, kb_id, ds_id, _SYNC_TIMEOUT_S)
    assert first["numberOfNewDocumentsIndexed"] == 2, (
        f"the first sync indexed {first['numberOfNewDocumentsIndexed']!r} documents, expected 2"
    )

    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_GENERATOR}"

    def _ask(question):
        return runtime.retrieve_and_generate(
            input={"text": question},
            retrieveAndGenerateConfiguration={
                "type": "KNOWLEDGE_BASE",
                "knowledgeBaseConfiguration": {
                    "knowledgeBaseId": kb_id,
                    "modelArn": model_arn,
                    "generationConfiguration": {
                        "inferenceConfig": {
                            "textInferenceConfig": {"temperature": 0.0, "maxTokens": 400}
                        }
                    },
                    "retrievalConfiguration": {"vectorSearchConfiguration": {"numberOfResults": 5}},
                },
            },
        )

    text, cited = _grounding(_ask(_QUESTION))
    assert docs["Heron"] in text and uris["Heron"] in cited, (
        f"before removal the answer {text!r} cites {sorted(cited)!r}, expected the Heron document"
    )

    s3.delete_object(Bucket=bucket, Key="heron.txt")
    second = _sync(agent, kb_id, ds_id, _RESYNC_TIMEOUT_S)
    assert second["numberOfDocumentsDeleted"] == 1, (
        f"the resync after removing one object reports {second!r}"
    )

    hits = runtime.retrieve(
        knowledgeBaseId=kb_id,
        retrievalQuery={"text": _QUESTION},
        retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 5}},
    )["retrievalResults"]
    found = {h["location"]["s3Location"]["uri"] for h in hits}
    assert uris["Heron"] not in found, f"Retrieve still returns the removed document: {found!r}"

    text, cited = _grounding(_ask(_QUESTION))
    assert docs["Heron"] not in text, f"the answer still quotes the removed document: {text!r}"
    assert uris["Heron"] not in cited, f"the answer still cites the removed document: {cited!r}"
    assert docs["Kestrel"] in text and cited == {uris["Kestrel"]}, (
        f"after the resync the answer {text!r} cites {sorted(cited)!r}, expected Kestrel alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
