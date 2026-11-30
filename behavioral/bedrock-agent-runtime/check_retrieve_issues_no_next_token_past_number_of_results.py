"""retrieve-issues-no-next-token-past-number-of-results."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-issues-no-next-token-past-number-of-results"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024
_ORCHARDS = ("Ashgrove", "Birchwick", "Cedarholm", "Dunmere", "Elmstead")
_PAGE = 2
_QUERY = "Which apple variety does each orchard grow?"


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _wait_for(read, done, what, budget_s=300.0):
    """Poll read() until done(value); raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last {value!r}")
        time.sleep(2.0)


def _until_role_usable(fn):
    """Call fn, backing off while a just-created role is not yet visible to Bedrock."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _gone(read, not_found, what, budget_s=240.0):
    """Poll read() until it raises one of not_found; a deleting resource still holds its role."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present {budget_s}s after its delete")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Retrieve over more matching documents than numberOfResults returns exactly that many and no
    nextToken; a numberOfResults covering every document returns each one once, also without a token."""
    s3 = ctx.client("s3")
    s3v = ctx.client("s3vectors")
    iam = ctx.client("iam")
    build = ctx.client("bedrock-agent")
    rt = ctx.client("bedrock-agent-runtime")

    bucket = ctx.unique_name("sim2real-rnt-docs-").lower()
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    expected_uris = set()
    for orchard in _ORCHARDS:
        key = f"orchard-{orchard.lower()}.txt"
        variety = ctx.unique_name(f"{orchard[:3]}pip").upper()
        s3.put_object(Bucket=bucket, Key=key, ContentType="text/plain",
                      Body=f"The {orchard} orchard grows only the {variety} apple variety.".encode())
        ctx.on_cleanup(_teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))
        expected_uris.add(f"s3://{bucket}/{key}")

    role_name = ctx.unique_name("sim2real-rnt-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    vector_bucket = ctx.unique_name("sim2real-rnt-vb-").lower()
    s3v.create_vector_bucket(vectorBucketName=vector_bucket)
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=vector_bucket),
                             "NotFoundException"))
    vector_bucket_arn = s3v.get_vector_bucket(vectorBucketName=vector_bucket)["vectorBucket"]["vectorBucketArn"]
    index_name = "passages"
    s3v.create_index(vectorBucketName=vector_bucket, indexName=index_name, dataType="float32",
                     dimension=_DIMENSION, distanceMetric="cosine")
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=vector_bucket, indexName=index_name), "NotFoundException"))
    index_arn = s3v.get_index(vectorBucketName=vector_bucket, indexName=index_name)["index"]["indexArn"]

    bucket_arn = f"arn:aws:s3:::{bucket}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="kb-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "bedrock:InvokeModel",
                 "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                 "Resource": [bucket_arn, f"{bucket_arn}/*"]},
                {"Effect": "Allow", "Action": "s3vectors:*",
                 "Resource": [vector_bucket_arn, f"{vector_bucket_arn}/*"]},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access"), "NoSuchEntity"))

    kb_id = _until_role_usable(lambda: build.create_knowledge_base(
        name=ctx.unique_name("sim2real-rnt-kb-"),
        roleArn=role_arn,
        knowledgeBaseConfiguration={
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"},
        },
        storageConfiguration={
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"vectorBucketArn": vector_bucket_arn, "indexArn": index_arn},
        },
        tags={"sim2real": CHECK},
    ))["knowledgeBase"]["knowledgeBaseId"]

    def _drop_kb() -> None:
        build.delete_knowledge_base(knowledgeBaseId=kb_id)
        _gone(lambda: build.get_knowledge_base(knowledgeBaseId=kb_id),
              ("ResourceNotFoundException",), "knowledge base")

    ctx.on_cleanup(_teardown(_drop_kb, "ResourceNotFoundException"))
    _wait_for(lambda: build.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s == "ACTIVE", "knowledge base ACTIVE")

    ds_id = build.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-rnt-ds-"),
        dataSourceConfiguration={"type": "S3", "s3Configuration": {"bucketArn": bucket_arn}},
    )["dataSource"]["dataSourceId"]

    def _drop_ds() -> None:
        build.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
        _gone(lambda: build.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
              ("ResourceNotFoundException",), "data source")

    ctx.on_cleanup(_teardown(_drop_ds, "ResourceNotFoundException"))
    _wait_for(lambda: build.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"],
              lambda s: s == "AVAILABLE", "data source AVAILABLE")

    job_id = build.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"]["ingestionJobId"]
    job = _wait_for(
        lambda: build.get_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id,
                                        ingestionJobId=job_id)["ingestionJob"],
        lambda j: j["status"] == "COMPLETE", "ingestion COMPLETE")
    indexed = job["statistics"]["numberOfNewDocumentsIndexed"]
    assert indexed == len(_ORCHARDS), f"expected {len(_ORCHARDS)} documents indexed, got {indexed}"

    def _ask(n):
        return rt.retrieve(
            knowledgeBaseId=kb_id,
            retrievalQuery={"text": _QUERY},
            retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": n}},
        )

    short = _ask(_PAGE)
    short_uris = [r["location"]["s3Location"]["uri"] for r in short["retrievalResults"]]
    assert len(short_uris) == _PAGE, (
        f"numberOfResults={_PAGE} over {len(_ORCHARDS)} documents must return {_PAGE}, got {len(short_uris)}")
    assert "nextToken" not in short, (
        f"a truncated Retrieve must not hand out a further page, got nextToken of length "
        f"{len(short['nextToken'])}")

    full = _ask(len(_ORCHARDS))
    full_uris = [r["location"]["s3Location"]["uri"] for r in full["retrievalResults"]]
    assert sorted(full_uris) == sorted(expected_uris), (
        f"numberOfResults={len(_ORCHARDS)} must return each ingested document once; got "
        f"{len(full_uris)} results, {len(set(full_uris))} distinct, {len(set(full_uris) & expected_uris)} ingested")
    assert "nextToken" not in full, "a Retrieve holding every document must not hand out a nextToken"
    assert set(short_uris) <= set(full_uris), (
        f"the truncated answer {sorted(short_uris)!r} must come from the full one {sorted(full_uris)!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
