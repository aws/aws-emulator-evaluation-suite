"""ingestion-job-reports-malformed-metadata-document-beside-indexed-ones."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingestion-job-reports-malformed-metadata-document-beside-indexed-ones"
GROUP = "partial-failure"
SERVICES = ["bedrock-agent"]

_MODEL_ID = "amazon.titan-embed-text-v2:0"
_DIMENSION = 256
_GOOD_KEYS = ("notes/alpha.txt", "notes/beta.txt")
_BAD_KEY = "notes/gamma.txt"
_ID = re.compile(r"[0-9a-zA-Z]{10}")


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


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds, at most ``budget_s`` seconds; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _text(topic: str) -> bytes:
    return (
        f"Field report on {topic}. The survey team measured soil moisture along the river "
        f"terraces and logged the readings for {topic} twice a day across one week."
    ).encode()


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-kbpart-").lower()
    args = {"Bucket": name}
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_role(ctx, iam, bucket_arn, vbucket_arn, index_arn, model_arn) -> str:
    name = ctx.unique_name("sim2real-kbpart-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": bucket_arn},
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"{bucket_arn}/*"},
            {
                "Effect": "Allow",
                "Action": [
                    "s3vectors:PutVectors", "s3vectors:GetVectors", "s3vectors:DeleteVectors",
                    "s3vectors:QueryVectors", "s3vectors:GetIndex", "s3vectors:ListVectors",
                ],
                "Resource": [vbucket_arn, index_arn],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="kb", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="kb"), "NoSuchEntity")
    )
    return arn


def _gone(read, not_found: str, what: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ``not_found``, so dependants are removed only afterwards."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present after {budget_s:.0f}s")
        time.sleep(2)


def _shaped(value, what: str) -> str:
    """Return ``value`` once it matches the documented ten-character alphanumeric id."""
    assert isinstance(value, str) and _ID.fullmatch(value), (
        f"{what} must be 10 ASCII letters or digits; got {len(str(value))} characters"
    )
    return value


def _documents(agent, kb_id, ds_id) -> dict:
    found = {}
    token = None
    while True:
        args = {"knowledgeBaseId": kb_id, "dataSourceId": ds_id, "maxResults": 50}
        if token:
            args["nextToken"] = token
        page = agent.list_knowledge_base_documents(**args)
        for d in page["documentDetails"]:
            found[d["identifier"]["s3"]["uri"]] = {
                "status": d["status"], "statusReason": d.get("statusReason")
            }
        token = page.get("nextToken")
        if not token:
            return found


def _run_job(agent, kb_id, ds_id, leg: str) -> dict:
    """Start one ingestion job and return its terminal description."""
    job_id = _shaped(
        agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"][
            "ingestionJobId"
        ],
        f"{leg}: ingestionJobId",
    )
    return _poll(
        lambda: agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"],
        lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"),
        f"{leg}: a terminal ingestion job status", 600,
    )


def _counts(job: dict) -> dict:
    stats = job.get("statistics", {})
    return {k: stats.get(k) for k in (
        "numberOfDocumentsScanned", "numberOfMetadataDocumentsScanned",
        "numberOfNewDocumentsIndexed", "numberOfModifiedDocumentsIndexed",
        "numberOfDocumentsDeleted", "numberOfDocumentsFailed", "numberOfDocumentsSkipped",
    )}


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An ingestion job refuses only the document whose metadata file is not valid JSON, naming it
    in failureReasons and counting it failed while the rest of the job is indexed; once the
    metadata is valid JSON the next job indexes that document too.
    """
    s3 = ctx.client("s3")
    s3v = ctx.client("s3vectors")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = _make_bucket(ctx, s3)
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    for key in _GOOD_KEYS + (_BAD_KEY,):
        s3.put_object(Bucket=bucket, Key=key, Body=_text(key), ContentType="text/plain")
    meta_key = f"{_BAD_KEY}.metadata.json"
    # Truncated JSON: the object exists beside its document but cannot be parsed.
    s3.put_object(Bucket=bucket, Key=meta_key, Body=b'{"metadataAttributes": {')
    good_uris = sorted(f"s3://{bucket}/{k}" for k in _GOOD_KEYS)
    bad_uri = f"s3://{bucket}/{_BAD_KEY}"

    vbucket = ctx.unique_name("sim2real-kbpart-").lower()[:63]
    s3v.create_vector_bucket(vectorBucketName=vbucket)
    ctx.on_cleanup(
        _teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=vbucket), "NotFoundException")
    )
    index = "chunks"
    s3v.create_index(
        vectorBucketName=vbucket, indexName=index, dataType="float32",
        dimension=_DIMENSION, distanceMetric="cosine",
    )
    ctx.on_cleanup(
        _teardown(lambda: s3v.delete_index(vectorBucketName=vbucket, indexName=index),
                  "NotFoundException")
    )
    vbucket_arn = f"arn:{partition}:s3vectors:{ctx.region}:{ctx.account}:bucket/{vbucket}"
    index_arn = f"{vbucket_arn}/index/{index}"
    model_arn = f"arn:{partition}:bedrock:{ctx.region}::foundation-model/{_MODEL_ID}"
    role_arn = _make_role(ctx, iam, bucket_arn, vbucket_arn, index_arn, model_arn)

    kb_args = {
        "name": ctx.unique_name("sim2real-kbpart-"),
        "roleArn": role_arn,
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": model_arn,
                "embeddingModelConfiguration": {
                    "bedrockEmbeddingModelConfiguration": {"dimensions": _DIMENSION}
                },
            },
        },
        "storageConfiguration": {
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"vectorBucketArn": vbucket_arn, "indexArn": index_arn},
        },
        "tags": {"sim2real": CHECK},
    }
    kb_id = None
    for attempt in range(8):  # a new role can be refused until IAM has propagated it
        try:
            kb_id = agent.create_knowledge_base(**kb_args)["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))

    def drop_kb() -> None:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
        _gone(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id),
              "ResourceNotFoundException", "knowledge base", 240)

    ctx.on_cleanup(_teardown(drop_kb, "ResourceNotFoundException"))
    _shaped(kb_id, "knowledgeBaseId")
    kb_status = _poll(
        lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"), "a settled knowledge base status", 180,
    )
    assert kb_status == "ACTIVE", f"knowledge base settled as {kb_status!r}, expected 'ACTIVE'"

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-kbpart-"),
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": bucket_arn, "inclusionPrefixes": ["notes/"]},
        },
        dataDeletionPolicy="RETAIN",
    )["dataSource"]["dataSourceId"]

    def drop_ds() -> None:
        agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
        _gone(lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
              "ResourceNotFoundException", "data source", 180)

    ctx.on_cleanup(_teardown(drop_ds, "ResourceNotFoundException"))
    _shaped(ds_id, "dataSourceId")

    # Job 1: one of the three documents carries unparseable metadata.
    first = _run_job(agent, kb_id, ds_id, "job with malformed metadata")
    assert first["status"] == "COMPLETE", (
        f"a refused document must not fail the whole job: status {first['status']!r}, "
        f"failureReasons {first.get('failureReasons')!r}"
    )
    want = {
        "numberOfDocumentsScanned": 3, "numberOfMetadataDocumentsScanned": 1,
        "numberOfNewDocumentsIndexed": 2, "numberOfModifiedDocumentsIndexed": 0,
        "numberOfDocumentsDeleted": 0, "numberOfDocumentsFailed": 1,
        "numberOfDocumentsSkipped": 0,
    }
    assert _counts(first) == want, (
        f"job 1 statistics: expected {want!r} (two documents indexed, the one with malformed "
        f"metadata failed), got {_counts(first)!r}"
    )
    reasons = " ".join(first.get("failureReasons") or [])
    assert bad_uri in reasons, (
        f"failureReasons must name the refused document {bad_uri!r}; got {reasons!r}"
    )
    named_good = [u for u in good_uris if u in reasons]
    assert named_good == [], (
        f"failureReasons names documents that were indexed: {named_good!r}; got {reasons!r}"
    )

    listed = _poll(lambda: _documents(agent, kb_id, ds_id),
                   lambda d: set(good_uris) <= set(d), "both well-formed documents listed", 120)
    assert sorted(listed) == good_uris, (
        f"ListKnowledgeBaseDocuments after job 1: expected exactly {good_uris!r}, the refused "
        f"document absent; got {sorted(listed)!r}"
    )
    statuses = {u: listed[u]["status"] for u in good_uris}
    assert set(statuses.values()) == {"INDEXED"}, f"well-formed documents: {statuses!r}"
    # A second, separate listing of the settled job: the refused document stays out of it.
    relisted = _documents(agent, kb_id, ds_id)
    assert sorted(relisted) == good_uris, (
        f"repeat ListKnowledgeBaseDocuments after job 1: expected exactly {good_uris!r}, the "
        f"refused document still absent; got {sorted(relisted)!r}"
    )

    # Job 2: the same document with its metadata repaired.
    repaired = {"metadataAttributes": {"site": {"value": {"type": "STRING",
                                                          "stringValue": "terrace"}}}}
    s3.put_object(Bucket=bucket, Key=meta_key, Body=json.dumps(repaired).encode())
    second = _run_job(agent, kb_id, ds_id, "job with repaired metadata")
    assert second["status"] == "COMPLETE", (
        f"job 2 status {second['status']!r}, failureReasons {second.get('failureReasons')!r}"
    )
    want_second = {
        "numberOfDocumentsScanned": 3, "numberOfMetadataDocumentsScanned": 1,
        "numberOfNewDocumentsIndexed": 1, "numberOfModifiedDocumentsIndexed": 0,
        "numberOfDocumentsDeleted": 0, "numberOfDocumentsFailed": 0,
        "numberOfDocumentsSkipped": 0,
    }
    assert _counts(second) == want_second, (
        f"job 2 statistics: expected {want_second!r} (only the repaired document is new), "
        f"got {_counts(second)!r}"
    )
    assert not second.get("failureReasons"), (
        f"job 2 refused nothing, yet failureReasons is {second.get('failureReasons')!r}"
    )
    everyone = sorted(good_uris + [bad_uri])
    after = _poll(lambda: _documents(agent, kb_id, ds_id),
                  lambda d: bad_uri in d, "the repaired document listed", 120)
    assert sorted(after) == everyone, (
        f"ListKnowledgeBaseDocuments after job 2: expected {everyone!r}, got {sorted(after)!r}"
    )
    assert after[bad_uri]["status"] == "INDEXED", (
        f"the repaired document is {after[bad_uri]!r}, expected status 'INDEXED'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
