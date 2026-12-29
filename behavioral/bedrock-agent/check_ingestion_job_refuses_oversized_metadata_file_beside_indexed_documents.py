"""ingestion-job-refuses-oversized-metadata-file-beside-indexed-documents."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingestion-job-refuses-oversized-metadata-file-beside-indexed-documents"
GROUP = "partial-failure"
SERVICES = ["bedrock-agent"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMS = 256
_PREFIX = "library/"
# Per-file metadata limit the ingestion job applies with an S3 Vectors index as the store.
_LIMIT = 1024
_AT = "library/at-limit.txt"
_OVER = "library/over-limit.txt"
_BARE = "library/no-metadata.txt"
_SIZES = {_AT: _LIMIT, _OVER: _LIMIT + 1}
_KB_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, settled, what: str, cap_s: float):
    """Read until ``settled(value)``; the wait is capped by the runner's remaining time."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 90))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _until_missing(read, code: str, what: str, cap_s: float) -> None:
    """Poll ``read`` until it is refused with ``code``, so what it used is removed afterwards."""
    deadline = time.monotonic() + cap_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable after {cap_s:.0f}s")
        time.sleep(2)


def _id(value, what: str) -> str:
    assert isinstance(value, str) and _KB_ID.fullmatch(value), (
        f"{what} should be ten ASCII letters or digits; got a {type(value).__name__} of "
        f"length {len(str(value))}"
    )
    return value


def _body(name: str) -> bytes:
    return (
        f"Catalogue entry for {name}. The archive keeps bound volumes of tide tables, each one "
        f"annotated by hand with the harbour soundings taken at dawn and at dusk."
    ).encode()


def _metadata(size: int) -> bytes:
    """A valid metadata file padded with JSON whitespace to exactly ``size`` bytes."""
    core = json.dumps({"metadataAttributes": {"shelf": {"value": {
        "type": "STRING", "stringValue": "east-wing"}}}})
    pad = size - len(core.encode())
    assert pad > 0, f"metadata core is {len(core)} bytes, larger than {size}"
    return (core[:-1] + " " * pad + core[-1:]).encode()


def _listed(agent, kb_id, ds_id) -> dict:
    out, token = {}, None
    while True:
        args = {"knowledgeBaseId": kb_id, "dataSourceId": ds_id, "maxResults": 25}
        if token:
            args["nextToken"] = token
        page = agent.list_knowledge_base_documents(**args)
        for doc in page["documentDetails"]:
            out[doc["identifier"]["s3"]["uri"]] = (doc["status"], doc.get("statusReason"))
        token = page.get("nextToken")
        if not token:
            return out


def _sync(ctx, agent, kb_id, ds_id, leg: str) -> dict:
    """Run one ingestion job on the data source and return it at its terminal status."""
    job_id = _id(agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)[
        "ingestionJob"]["ingestionJobId"], f"{leg}: ingestionJobId")
    return _wait(ctx, lambda: agent.get_ingestion_job(
        knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id)["ingestionJob"],
        lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"), f"{leg}: status", 600)


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With an S3 Vectors store an ingestion job ignores only the document whose metadata file
    exceeds 1024 bytes, counts it in failureReasons and still completes, indexing the rest; a file
    of exactly 1024 bytes is accepted, and once the refused file fits the next job indexes it.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/s3-data-source-connector.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-bedrock-kb.html
    """
    s3 = ctx.client("s3")
    vectors = ctx.client("s3vectors")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    part = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-kbmeta-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    def drain_bucket() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(drain_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:{part}:s3:::{bucket}"
    for key in list(_SIZES) + [_BARE]:
        s3.put_object(Bucket=bucket, Key=key, Body=_body(key), ContentType="text/plain")
    for key, size in _SIZES.items():
        s3.put_object(Bucket=bucket, Key=f"{key}.metadata.json", Body=_metadata(size))

    store = ctx.unique_name("sim2real-kbmeta-").lower()[:63]
    vectors.create_vector_bucket(vectorBucketName=store)
    ctx.on_cleanup(_teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=store),
                             "NotFoundException"))
    vectors.create_index(vectorBucketName=store, indexName="passages", dataType="float32",
                         dimension=_DIMS, distanceMetric="euclidean")
    ctx.on_cleanup(_teardown(
        lambda: vectors.delete_index(vectorBucketName=store, indexName="passages"),
        "NotFoundException"))
    store_arn = f"arn:{part}:s3vectors:{ctx.region}:{ctx.account}:bucket/{store}"
    index_arn = f"{store_arn}/index/passages"
    model_arn = f"arn:{part}:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"

    role = ctx.unique_name("sim2real-kbmeta-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": bucket_arn},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{bucket_arn}/*"},
        {"Effect": "Allow", "Action": ["s3vectors:PutVectors", "s3vectors:GetVectors",
                                       "s3vectors:DeleteVectors", "s3vectors:QueryVectors",
                                       "s3vectors:GetIndex", "s3vectors:ListVectors"],
         "Resource": [store_arn, index_arn]}]}
    iam.put_role_policy(RoleName=role, PolicyName="ingest", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="ingest"), "NoSuchEntity"))

    kb_request = {
        "name": ctx.unique_name("sim2real-kbmeta-"),
        "roleArn": role_arn,
        "knowledgeBaseConfiguration": {"type": "VECTOR", "vectorKnowledgeBaseConfiguration": {
            "embeddingModelArn": model_arn,
            "embeddingModelConfiguration": {
                "bedrockEmbeddingModelConfiguration": {"dimensions": _DIMS}}}},
        "storageConfiguration": {"type": "S3_VECTORS", "s3VectorsConfiguration": {
            "vectorBucketArn": store_arn, "indexArn": index_arn}},
        "tags": {"sim2real": CHECK},
    }
    kb_id = None
    for attempt in range(1, 9):
        try:
            kb_id = agent.create_knowledge_base(**kb_request)["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            # A role IAM has not propagated yet is refused as a validation error.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 20))

    def drop_kb(k=kb_id) -> None:
        agent.delete_knowledge_base(knowledgeBaseId=k)
        _until_missing(lambda: agent.get_knowledge_base(knowledgeBaseId=k),
                       "ResourceNotFoundException", "knowledge base", 240)

    ctx.on_cleanup(_teardown(drop_kb, "ResourceNotFoundException"))
    _id(kb_id, "knowledgeBaseId")
    state = _wait(ctx, lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"][
        "status"], lambda s: s in ("ACTIVE", "FAILED"), "knowledge base status", 180)
    assert state == "ACTIVE", f"knowledge base status {state!r}, expected 'ACTIVE'"

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-kbmeta-"),
        dataSourceConfiguration={"type": "S3", "s3Configuration": {
            "bucketArn": bucket_arn, "inclusionPrefixes": [_PREFIX]}},
        dataDeletionPolicy="RETAIN",
    )["dataSource"]["dataSourceId"]

    def drop_ds(k=kb_id, d=ds_id) -> None:
        agent.delete_data_source(knowledgeBaseId=k, dataSourceId=d)
        _until_missing(lambda: agent.get_data_source(knowledgeBaseId=k, dataSourceId=d),
                       "ResourceNotFoundException", "data source", 180)

    ctx.on_cleanup(_teardown(drop_ds, "ResourceNotFoundException"))
    _id(ds_id, "dataSourceId")

    uri = {key: f"s3://{bucket}/{key}" for key in (_AT, _OVER, _BARE)}

    first = _sync(ctx, agent, kb_id, ds_id, "job with a metadata file one byte over the limit")
    assert first["status"] == "COMPLETE", (
        f"one oversized metadata file must not fail the job: status {first['status']!r}, "
        f"failureReasons {first.get('failureReasons')!r}"
    )
    reason = json.dumps([
        f"Ignored 1 files as the associated metadata was larger than service limit of "
        f"MaximumFileSizeSupported: {_LIMIT} bytes"
    ])
    assert first.get("failureReasons") == [reason], (
        f"failureReasons after job 1: expected [{reason!r}], got {first.get('failureReasons')!r}"
    )
    stats_first = {
        "numberOfDocumentsScanned": 3, "numberOfMetadataDocumentsScanned": 2,
        "numberOfNewDocumentsIndexed": 2, "numberOfModifiedDocumentsIndexed": 0,
        "numberOfMetadataDocumentsModified": 0, "numberOfDocumentsDeleted": 0,
        "numberOfDocumentsFailed": 0, "numberOfDocumentsSkipped": 0,
    }
    assert first.get("statistics") == stats_first, (
        f"job 1 statistics: expected {stats_first!r} (the document at the limit and the one "
        f"without metadata indexed, the oversized one ignored), got {first.get('statistics')!r}"
    )
    accepted = sorted([uri[_AT], uri[_BARE]])
    seen = _wait(ctx, lambda: _listed(agent, kb_id, ds_id),
                 lambda d: set(accepted) <= set(d), "both accepted documents listed", 120)
    assert sorted(seen) == accepted, (
        f"documents after job 1: expected exactly {accepted!r}, the oversized one absent; "
        f"got {sorted(seen)!r}"
    )
    assert {u: seen[u][0] for u in accepted} == dict.fromkeys(accepted, "INDEXED"), (
        f"accepted documents after job 1: {seen!r}"
    )

    # Shrink the refused file to exactly the limit: the next job takes the same document.
    s3.put_object(Bucket=bucket, Key=f"{_OVER}.metadata.json", Body=_metadata(_LIMIT))
    second = _sync(ctx, agent, kb_id, ds_id, "job after the metadata file was shrunk")
    assert second["status"] == "COMPLETE", (
        f"job 2 status {second['status']!r}, failureReasons {second.get('failureReasons')!r}"
    )
    assert second.get("failureReasons", []) == [], (
        f"job 2 refused nothing, yet failureReasons is {second.get('failureReasons')!r}"
    )
    stats_second = dict(stats_first, numberOfNewDocumentsIndexed=1)
    assert second.get("statistics") == stats_second, (
        f"job 2 statistics: expected {stats_second!r} (only the formerly refused document is "
        f"new), got {second.get('statistics')!r}"
    )
    every = sorted(uri.values())
    final = _wait(ctx, lambda: _listed(agent, kb_id, ds_id),
                  lambda d: uri[_OVER] in d, "the formerly refused document listed", 120)
    assert sorted(final) == every, (
        f"documents after job 2: expected {every!r}, got {sorted(final)!r}"
    )
    assert final[uri[_OVER]][0] == "INDEXED", (
        f"the document whose metadata now fits is {final[uri[_OVER]]!r}, expected 'INDEXED'"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
