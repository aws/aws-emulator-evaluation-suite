"""knowledge-base-data-automation-parser-indexes-a-pdf-with-status-permission."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "knowledge-base-data-automation-parser-indexes-a-pdf-with-status-permission"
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


def _pdf(text: str) -> bytes:
    """A one-page PDF carrying ``text`` in Helvetica, with a correct cross-reference table."""
    stream = f"BT /F1 14 Tf 72 720 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A data source keeps the Bedrock Data Automation parsing strategy it is created with and,
    with a role granted data-automation invocation and status reads, indexes one PDF.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-permissions.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-data-source-customize-ingestion.html
    """
    bedrock = ctx.client("bedrock")
    agent = ctx.client("bedrock-agent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    partition = iam.meta.partition

    model_arn = _embedding_model_arn(bedrock, _TEXT_EMBEDDER)
    store = _vector_index(ctx, partition)

    source = ctx.unique_name("sim2real-xsvc-kbsrc-").lower()
    create = {"Bucket": source}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=source), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, source), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=source, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(
        Bucket=source, Key="docs/lighthouse.pdf", ContentType="application/pdf",
        Body=_pdf("The harbour lighthouse lamp turns once every twelve seconds."),
    )

    role_arn = _service_role(ctx, iam, partition, [
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
        {"Effect": "Allow",
         "Action": ["s3vectors:GetIndex", "s3vectors:QueryVectors", "s3vectors:PutVectors",
                    "s3vectors:GetVectors", "s3vectors:DeleteVectors"],
         "Resource": store[1]},
        {"Effect": "Allow", "Action": ["s3:ListBucket"],
         "Resource": f"arn:{partition}:s3:::{source}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:{partition}:s3:::{source}/*"},
        {"Effect": "Allow", "Action": "bedrock:InvokeDataAutomationAsync",
         "Resource": [
             f"arn:{partition}:bedrock:{ctx.region}:aws:data-automation-project/public-rag-default",
             f"arn:{partition}:bedrock:*::data-automation-profile/*",
             f"arn:{partition}:bedrock:*:{ctx.account}:data-automation-profile/*",
         ]},
        {"Effect": "Allow", "Action": "bedrock:GetDataAutomationStatus",
         "Resource": [
             f"arn:{partition}:bedrock:{ctx.region}::data-automation-invocation/*",
             f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:data-automation-invocation/*",
         ]},
    ])

    name = ctx.unique_name("sim2real-xsvc-kbidx-")
    request = _kb_request(ctx, name, role_arn, model_arn, store)
    vector = request["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"]
    vector["supplementalDataStorageConfiguration"] = {"storageLocations": [
        {"type": "S3", "s3Location": {"uri": f"s3://{source}"}}
    ]}
    kb_id = _create_active_kb(ctx, agent, request)

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-xsvc-kbds-"),
        dataSourceConfiguration={
            "type": "S3",
            # extracted media lands in the same bucket, so only docs/ is ingested
            "s3Configuration": {"bucketArn": f"arn:{partition}:s3:::{source}",
                                "inclusionPrefixes": ["docs/"]},
        },
        vectorIngestionConfiguration={"parsingConfiguration": {
            "parsingStrategy": "BEDROCK_DATA_AUTOMATION",
            "bedrockDataAutomationConfiguration": {"parsingModality": "MULTIMODAL"},
        }},
        dataDeletionPolicy="RETAIN",
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(_teardown(
        lambda: agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        "ResourceNotFoundException",
    ))
    held = agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]
    parsing = held["vectorIngestionConfiguration"]["parsingConfiguration"]
    assert parsing["parsingStrategy"] == "BEDROCK_DATA_AUTOMATION", f"data source parses {parsing!r}"
    modality = parsing["bedrockDataAutomationConfiguration"]["parsingModality"]
    assert modality == "MULTIMODAL", f"data automation modality {modality!r}"

    job_id = agent.start_ingestion_job(
        knowledgeBaseId=kb_id, dataSourceId=ds_id
    )["ingestionJob"]["ingestionJobId"]
    deadline = time.monotonic() + min(600.0, ctx.time_left() / 2)
    while True:
        job = agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"]
        if job["status"] in ("COMPLETE", "FAILED", "STOPPED"):
            break
        assert time.monotonic() < deadline, f"ingestion still {job['status']!r} at deadline"
        time.sleep(2)
    assert job["status"] == "COMPLETE", (
        f"ingestion ended {job['status']!r}: {job.get('failureReasons')!r}"
    )
    stats = job["statistics"]
    assert stats["numberOfDocumentsScanned"] == 1, f"scanned {stats!r}"
    assert stats["numberOfNewDocumentsIndexed"] == 1, f"indexed {stats!r}"
    assert stats["numberOfDocumentsFailed"] == 0, f"failed {stats!r}"

    docs = []
    for page in agent.get_paginator("list_knowledge_base_documents").paginate(
        knowledgeBaseId=kb_id, dataSourceId=ds_id
    ):
        docs.extend(page["documentDetails"])
    found = [(d["identifier"]["s3"]["uri"], d["status"]) for d in docs]
    assert found == [(f"s3://{source}/docs/lighthouse.pdf", "INDEXED")], (
        f"documents in the knowledge base: {found!r}"
    )

    agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    deadline = time.monotonic() + min(180.0, ctx.time_left() / 2)
    while True:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message", "")
            break
        assert time.monotonic() < deadline, "knowledge base still present after its delete"
        time.sleep(2)
    assert code == "ResourceNotFoundException", f"deleted knowledge base read answered {code!r}"
    assert message.startswith("KnowledgeBase with id ") and message.endswith(" is not found."), (
        f"deleted knowledge base read message {message!r}"
    )
    assert kb_id in message, "the not-found message does not name the deleted knowledge base"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
