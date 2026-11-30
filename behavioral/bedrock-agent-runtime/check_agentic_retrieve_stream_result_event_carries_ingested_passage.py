"""agentic-retrieve-stream-result-event-carries-ingested-passage."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-result-event-carries-ingested-passage"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_SOURCE_KEY = "lighthouse-ledger.txt"
_READY_WAIT_S = 300.0
_INGEST_WAIT_S = 600.0
_GONE_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raises with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        assert time.monotonic() < deadline, f"{what}: still {value!r} after {budget_s}s"
        time.sleep(2)
        value = read()
    return value


def _delete_and_wait(delete, read) -> None:
    """Delete, then poll ``read`` until the resource answers ResourceNotFoundException."""
    delete()
    deadline = time.monotonic() + _GONE_WAIT_S
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < deadline, f"still present {_GONE_WAIT_S}s after its delete"
        time.sleep(2)


def _until_role_usable(fn):
    """Retry ``fn`` while a just-created role is not yet assumable; at most 10 attempts."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ValidationException") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _source_bucket(ctx, passage: str) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-agentic-src-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=passage.encode(), ContentType="text/plain")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_SOURCE_KEY), "NoSuchKey"))
    return bucket


def _kb_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-agentic-kb-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-source", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-source"), "NoSuchEntity")
    )
    return arn


def _managed_kb(ctx, bucket: str, role_arn: str) -> str:
    """A managed knowledge base over ``bucket`` with one completed ingestion."""
    agent = ctx.client("bedrock-agent")
    kb_id = _until_role_usable(
        lambda: agent.create_knowledge_base(
            name=ctx.unique_name("sim2real-agentic-kb-"),
            roleArn=role_arn,
            knowledgeBaseConfiguration={
                "type": "MANAGED",
                "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
            },
            tags={"sim2real": CHECK},
        )
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_and_wait(
                lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id),
                lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id),
            ),
            "ResourceNotFoundException",
        )
    )
    _wait_for(
        lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s == "ACTIVE",
        budget_s=_READY_WAIT_S,
        what="knowledge base status",
    )
    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-agentic-ds-"),
        dataDeletionPolicy="DELETE",
        dataSourceConfiguration={
            "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
            "managedKnowledgeBaseConnectorConfiguration": {
                "connectorParameters": {
                    "type": "S3",
                    "version": "1",
                    "connectionConfiguration": {"bucketName": bucket, "bucketOwnerAccountId": ctx.account},
                    "deletionProtectionConfiguration": {"enableDeletionProtection": False},
                }
            },
        },
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_and_wait(
                lambda: agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
                lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
            ),
            "ResourceNotFoundException",
        )
    )
    _wait_for(
        lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"],
        lambda s: s == "AVAILABLE",
        budget_s=_READY_WAIT_S,
        what="data source status",
    )
    job_id = agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"][
        "ingestionJobId"
    ]
    job = _wait_for(
        lambda: agent.get_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id)[
            "ingestionJob"
        ],
        lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"),
        budget_s=_INGEST_WAIT_S,
        what="ingestion job",
    )
    assert job["status"] == "COMPLETE", f"ingestion of one text object ended {job['status']!r}"
    return kb_id


def _stream(runtime, kb_id: str, question: str, **extra) -> list[dict]:
    resp = runtime.agentic_retrieve_stream(
        messages=[{"role": "user", "content": {"text": question}}],
        retrievers=[{"description": "Lighthouse ledger", "configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        agenticRetrieveConfiguration={"foundationModelType": "MANAGED", "maxAgentIteration": 2},
        **extra,
    )
    return [dict(event) for event in resp["stream"]]


@tags("axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """AgenticRetrieveStream on a managed knowledge base ends its stream with one result event whose
    results carry the ingested passage, plus a cited answer only when generateResponse is left on.
    """
    runtime = ctx.client("bedrock-agent-runtime")
    keeper = ctx.unique_name("Keeper").replace("-", "")
    passage = f"The ledger records that the lighthouse keeper on duty during the winter storm was {keeper}."
    question = "Who was the lighthouse keeper on duty during the winter storm?"

    bucket = _source_bucket(ctx, passage)
    kb_id = _managed_kb(ctx, bucket, _kb_role(ctx, bucket))

    document_id = f"s3://{bucket}/{_SOURCE_KEY}"

    bare = _stream(runtime, kb_id, question, generateResponse=False)
    bare_result = _single_terminal_result(bare, "generateResponse=False")
    assert not [e for e in bare if "responseEvent" in e], (
        f"generateResponse=False must stream no responseEvent; got {[sorted(e) for e in bare]!r}"
    )
    assert "generatedResponse" not in bare_result, (
        f"generateResponse=False must leave generatedResponse out of the result; got "
        f"{bare_result.get('generatedResponse')!r}"
    )
    _assert_passage(bare_result, passage, kb_id, document_id, "generateResponse=False")

    full = _stream(runtime, kb_id, question)
    result = _single_terminal_result(full, "generateResponse default")
    results = _assert_passage(result, passage, kb_id, document_id, "generateResponse default")
    answer = result["generatedResponse"]["answer"]
    streamed = "".join(e["responseEvent"]["text"] for e in full if "responseEvent" in e)
    assert answer and streamed == answer, (
        f"the responseEvent texts must concatenate to the result's answer; streamed "
        f"{streamed!r}, answer {answer!r}"
    )
    citations = result["generatedResponse"]["citations"]
    assert citations, f"an answer grounded in {len(results)} result(s) carried no citation"
    for i, citation in enumerate(citations):
        span = (citation["startIndex"], citation["endIndex"])
        assert 0 <= span[0] <= span[1] <= len(answer), (
            f"citation {i}: span {span!r} lies outside the {len(answer)}-character answer"
        )
        indexes = [r["resultIndex"] for r in citation["references"]]
        assert indexes and all(0 <= x < len(results) for x in indexes), (
            f"citation {i}: resultIndex values {indexes!r} must index the {len(results)} result(s)"
        )

    hits = runtime.retrieve(knowledgeBaseId=kb_id, retrievalQuery={"text": question})["retrievalResults"]
    assert [h["documentId"] for h in hits if h["content"]["text"] == passage] == [document_id], (
        f"Retrieve on the same knowledge base must return the ingested passage from "
        f"{_SOURCE_KEY!r}; got {[(h['documentId'], h['content']['text'][:80]) for h in hits]!r}"
    )


def _single_terminal_result(events: list[dict], leg: str) -> dict:
    """The stream's one result event, which must be its last event, with no error member."""
    errors = [k for e in events for k in e if k.endswith("Exception")]
    assert errors == [], f"{leg}: the stream carried error event(s) {errors!r}"
    positions = [i for i, e in enumerate(events) if "result" in e]
    assert positions == [len(events) - 1], (
        f"{leg}: expected exactly one result event, last of {len(events)}; result events at "
        f"{positions!r}, event kinds {[sorted(e) for e in events]!r}"
    )
    return events[-1]["result"]


def _assert_passage(result: dict, passage: str, kb_id: str, document_id: str, leg: str) -> list:
    results = result["results"]
    matching = [r for r in results if r["content"]["text"] == passage]
    assert len(matching) == 1, (
        f"{leg}: exactly one result must carry the ingested passage verbatim; got texts "
        f"{[r['content']['text'][:80] for r in results]!r}"
    )
    found = matching[0]
    assert found["sourceRetriever"]["identifier"] == kb_id, (
        f"{leg}: the passage's sourceRetriever must name the queried knowledge base; got "
        f"{found['sourceRetriever']!r}"
    )
    assert found["metadata"]["_document_id"] == document_id, (
        f"{leg}: the passage's _document_id must be its source object {document_id!r}; got "
        f"{found['metadata'].get('_document_id')!r}"
    )
    return results

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
