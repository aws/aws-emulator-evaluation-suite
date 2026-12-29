"""start-ingestion-job-reads-a-source-only-the-knowledge-base-role-may-read."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-ingestion-job-reads-a-source-only-the-knowledge-base-role-may-read"
GROUP = "cross-service"
SERVICES = ["bedrock-agent", "iam"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024
_DOC_KEY = "notes/field-guide.txt"
_DOC_TEXT = (
    "The lighthouse keeper logs the tide at dawn and dusk. Each entry records the water level, "
    "the wind direction and whether the fog bell was rung during the watch."
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(wanted, left - 60.0))


def _wait_until(ctx, read, done, failed, what: str, wanted_s: float):
    """Read until ``done(value)``; ``failed(value)`` or the deadline raises naming the last value."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if failed(value):
            raise AssertionError(f"{what} reached a failed state: {value!r}")
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not settle in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _source_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-kbsrc-").lower()[:63]
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":  # S3 refuses a us-east-1 LocationConstraint.
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        try:
            listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchBucket":
                return
            raise
        for obj in listed:
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _vector_store(ctx, partition: str) -> dict:
    vectors = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-xsvc-kbvec-").lower()[:63]
    index = "passages"
    vectors.create_vector_bucket(vectorBucketName=bucket)
    ctx.on_cleanup(
        _teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=bucket), "NotFoundException")
    )
    vectors.create_index(
        vectorBucketName=bucket,
        indexName=index,
        dataType="float32",
        dimension=_DIMENSION,
        distanceMetric="cosine",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: vectors.delete_index(vectorBucketName=bucket, indexName=index),
            "NotFoundException",
        )
    )
    bucket_arn = f"arn:{partition}:s3vectors:{ctx.region}:{ctx.account}:bucket/{bucket}"
    return {"bucket": bucket, "index": index, "bucket_arn": bucket_arn,
            "index_arn": f"{bucket_arn}/index/{index}"}


def _kb_role(ctx, iam, partition: str, source_arn: str, store: dict, model_arn: str) -> dict:
    name = ctx.unique_name("sim2real-xsvc-kbrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn":
                            f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:knowledge-base/*"},
            },
        }],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": source_arn},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{source_arn}/*"},
            {"Effect": "Allow",
             "Action": ["s3vectors:GetIndex", "s3vectors:PutVectors", "s3vectors:GetVectors",
                        "s3vectors:QueryVectors", "s3vectors:DeleteVectors",
                        "s3vectors:ListVectors"],
             "Resource": [store["bucket_arn"], store["index_arn"]]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="ingest", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="ingest"),
                  "NoSuchEntity")
    )
    return role


def _create_kb(ctx, agent, role_arn: str, model_arn: str, store: dict) -> str:
    """Create the knowledge base, retrying only while the new role is not yet usable."""
    pause = 2.0
    for attempt in range(10):
        try:
            kb = agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-xsvc-kb-")[:100],
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {"embeddingModelArn": model_arn},
                },
                storageConfiguration={
                    "type": "S3_VECTORS",
                    "s3VectorsConfiguration": {"vectorBucketArn": store["bucket_arn"],
                                               "indexArn": store["index_arn"]},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]
            return kb["knowledgeBaseId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            # A role created moments ago is refused until IAM has propagated it.
            if code not in ("AccessDeniedException", "ValidationException") or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_kb(ctx, agent, kb_id: str) -> None:
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait_until(ctx, lambda: _gone(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)),
                bool, lambda v: False, f"deletion of knowledge base {kb_id}", 300.0)


def _delete_ds(ctx, agent, kb_id: str, ds_id: str) -> None:
    try:
        agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait_until(
        ctx,
        lambda: _gone(lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)),
        bool, lambda v: False, f"deletion of data source {ds_id}", 300.0)


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """StartIngestionJob passes no role: ingestion reads the source as the knowledge base's own
    role, so it indexes an object a bucket policy denies to every other principal, the caller too.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-permissions.html
    """
    sts, iam, s3 = ctx.client("sts"), ctx.client("iam"), ctx.client("s3")
    agent, vectors = ctx.client("bedrock-agent"), ctx.client("s3vectors")
    caller_arn = sts.get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]
    model_arn = f"arn:{partition}:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"

    bucket = _source_bucket(ctx, s3)
    source_arn = f"arn:{partition}:s3:::{bucket}"
    store = _vector_store(ctx, partition)
    role = _kb_role(ctx, iam, partition, source_arn, store, model_arn)
    role_arn = role["Arn"]
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role['RoleName'])}",
                        role_arn), f"role ARN {role_arn!r} is not this account's role"

    marker = uuid.uuid4().hex
    s3.put_object(Bucket=bucket, Key=_DOC_KEY, Body=f"{_DOC_TEXT} Watch {marker}.".encode(),
                  ContentType="text/plain")
    # The caller can read the object before the policy: the refusal below is the policy's doing.
    body = s3.get_object(Bucket=bucket, Key=_DOC_KEY)["Body"].read().decode()
    assert marker in body, f"the caller must read its own object before the deny, got {body!r}"

    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OnlyTheKnowledgeBaseRoleReads",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "s3:GetObject",
            "Resource": f"{source_arn}/*",
            "Condition": {"ArnNotEquals": {"aws:PrincipalArn": role_arn}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket), "NoSuchBucket"))

    object_arn = f"{source_arn}/{_DOC_KEY}"
    expected = ("AccessDenied",
                f"User: {caller_arn} is not authorized to perform: s3:GetObject on resource: "
                f"\"{object_arn}\" with an explicit deny in a resource-based policy")

    def caller_refused():
        """The caller's refusal once the policy applies; None while a read still succeeds."""
        try:
            s3.get_object(Bucket=bucket, Key=_DOC_KEY)["Body"].close()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            assert got == expected, f"caller GetObject: expected {expected!r}, got {got!r}"
            return got
        return None

    # A bucket policy can take a moment to apply; wait for the deny to bite the caller.
    got = _wait_until(ctx, caller_refused, lambda v: v is not None, lambda v: False,
                      "the bucket policy's deny of the caller's GetObject", 120.0)
    assert got == expected, f"caller GetObject: expected {expected!r}, got {got!r}"

    kb_id = _create_kb(ctx, agent, role_arn, model_arn, store)
    ctx.on_cleanup(lambda k=kb_id: _delete_kb(ctx, agent, k))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", kb_id), f"knowledge base id {kb_id!r} off its pattern"
    kb = _wait_until(ctx, lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
                     lambda v: v["status"] == "ACTIVE", lambda v: v["status"] == "FAILED",
                     f"knowledge base {kb_id}", 240.0)
    assert kb["roleArn"] == role_arn, f"the knowledge base is bound to {kb['roleArn']!r}"

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name="tide-notes",
        dataSourceConfiguration={"type": "S3", "s3Configuration": {"bucketArn": source_arn}},
        dataDeletionPolicy="DELETE",
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(lambda k=kb_id, d=ds_id: _delete_ds(ctx, agent, k, d))
    _wait_until(ctx, lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
                ["dataSource"]["status"],
                lambda v: v == "AVAILABLE", lambda v: v == "DELETE_UNSUCCESSFUL",
                f"data source {ds_id}", 180.0)

    started = agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"]
    job_id = started["ingestionJobId"]
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", job_id), f"ingestion job id {job_id!r} off its pattern"
    job = _wait_until(
        ctx,
        lambda: agent.get_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id,
                                        ingestionJobId=job_id)["ingestionJob"],
        lambda v: v["status"] == "COMPLETE",
        lambda v: v["status"] in ("FAILED", "STOPPED"),
        f"ingestion job {job_id}", 600.0)
    stats = job["statistics"]
    assert stats["numberOfDocumentsScanned"] == 1, f"documents scanned: {stats!r}"
    assert stats["numberOfNewDocumentsIndexed"] == 1, f"documents indexed as new: {stats!r}"
    assert stats["numberOfDocumentsFailed"] == 0, f"documents failed: {stats!r}"

    # The vectors landed in the store: the role really read the bytes the caller may not read.
    listed = vectors.list_vectors(vectorBucketName=store["bucket"], indexName=store["index"],
                                  returnMetadata=True)["vectors"]
    assert listed, "the index holds no vector after a complete ingestion of one document"
    texts = " ".join(json.dumps(v.get("metadata", {})) for v in listed)
    assert marker in texts, (
        f"no vector carries the denied object's text marker; metadata keys "
        f"{sorted({k for v in listed for k in v.get('metadata', {})})!r}"
    )

    # The caller is still refused afterwards: the ingestion did not widen its access.
    after = _refusal(lambda: s3.get_object(Bucket=bucket, Key=_DOC_KEY))
    assert after == expected, f"caller GetObject after ingestion: expected {expected!r}, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
