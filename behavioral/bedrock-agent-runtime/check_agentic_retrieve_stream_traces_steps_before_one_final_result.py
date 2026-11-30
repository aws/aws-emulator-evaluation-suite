"""agentic-retrieve-stream-traces-steps-before-one-final-result."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-traces-steps-before-one-final-result"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

# Managed knowledge bases build their index in the background; ingestion of one small file
# and each delete are bounded separately.
_KB_READY_DEADLINE_S = 300.0
_INGEST_DEADLINE_S = 600.0
_DELETE_DEADLINE_S = 600.0
_IAM_ATTEMPTS = 8


def _poll(read, done, deadline_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the deadline passes."""
    end = time.monotonic() + deadline_s
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {deadline_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _status(read):
    """The status ``read`` returns, or None once the resource is gone."""
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _remove_data_source(agent, kb_id: str, ds_id: str) -> None:
    """Delete the data source and wait until it is gone, so its role and bucket outlive it."""
    read = lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"]
    _poll(lambda: _status(read), lambda s: s != "CREATING", _DELETE_DEADLINE_S, "data source settled")
    _ignore_missing(
        lambda: agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        "ResourceNotFoundException",
    )()
    final = _poll(lambda: _status(read), lambda s: s in (None, "DELETE_UNSUCCESSFUL"),
                  _DELETE_DEADLINE_S, "data source deleted")
    assert final is None, f"data source delete ended in {final!r}"


def _remove_knowledge_base(agent, kb_id: str) -> None:
    """Delete the knowledge base and wait until it is gone, so its role outlives it."""
    read = lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    _poll(lambda: _status(read), lambda s: s != "CREATING", _DELETE_DEADLINE_S, "knowledge base settled")
    _ignore_missing(lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")()
    final = _poll(lambda: _status(read), lambda s: s in (None, "DELETE_UNSUCCESSFUL"),
                  _DELETE_DEADLINE_S, "knowledge base deleted")
    assert final is None, f"knowledge base delete ended in {final!r}"


def _ingested_knowledge_base(ctx, sentence: str) -> str:
    """A managed knowledge base holding one S3 document with ``sentence``, fully ingested."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")

    bucket = ctx.unique_name("sim2real-agtrace-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "almanac/tides.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=sentence.encode("utf-8"), ContentType="text/plain")
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    role = ctx.unique_name("sim2real-agtrace-kb-")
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
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_docs = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-documents", PolicyDocument=json.dumps(read_docs))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-documents"), "NoSuchEntity"))

    kb_id = None
    for attempt in range(_IAM_ATTEMPTS):
        try:
            kb_id = agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-agtrace-"),
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "MANAGED",
                    "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            # A seconds-old role may not be assumable yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == _IAM_ATTEMPTS - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _remove_knowledge_base(agent, kb_id))
    _poll(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
          lambda s: s == "ACTIVE", _KB_READY_DEADLINE_S, "knowledge base ACTIVE")

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-agtrace-"),
        dataSourceConfiguration={
            "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
            "managedKnowledgeBaseConnectorConfiguration": {"connectorParameters": {
                "type": "S3",
                "version": "1",
                "connectionConfiguration": {"bucketName": bucket, "bucketOwnerAccountId": ctx.account},
                "aclEnabled": False,
            }},
        },
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(lambda: _remove_data_source(agent, kb_id, ds_id))
    _poll(lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"],
          lambda s: s != "CREATING", _KB_READY_DEADLINE_S, "data source AVAILABLE")

    job_id = agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"][
        "ingestionJobId"]
    read_job = lambda: agent.get_ingestion_job(
        knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id)["ingestionJob"]
    # The data source cannot be deleted while its ingestion job runs.
    ctx.on_cleanup(lambda: _poll(lambda: read_job()["status"],
                                 lambda s: s in ("COMPLETE", "FAILED", "STOPPED"),
                                 _INGEST_DEADLINE_S, "ingestion job finished"))
    job = _poll(read_job, lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"),
                _INGEST_DEADLINE_S, "ingestion job finished")
    assert job["status"] == "COMPLETE", (
        f"ingesting one text file ended {job['status']!r} with {job.get('failureReasons')!r}")
    indexed = job["statistics"]["numberOfNewDocumentsIndexed"]
    assert indexed == 1, f"ingestion indexed {indexed!r} new documents from a bucket holding one"
    return kb_id


def _stream_events(runtime, kb_id: str, question: str, iterations: int) -> list[dict]:
    resp = runtime.agentic_retrieve_stream(
        messages=[{"role": "user", "content": {"text": question}}],
        retrievers=[{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        agenticRetrieveConfiguration={"maxAgentIteration": iterations},
        generateResponse=False,
    )
    return list(resp["stream"])


def _steps(events: list[dict]) -> list[tuple[str, str]]:
    return [(e["traceEvent"]["attributes"]["step"], e["traceEvent"]["attributes"]["status"])
            for e in events if "traceEvent" in e]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """AgenticRetrieveStream emits trace events whose every step ends SUCCEEDED before one final
    result event carrying the ingested chunk; zero iterations run no Planning step.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_AgenticRetrieveStream.html
    """
    runtime = ctx.client("bedrock-agent-runtime")
    beacon = ctx.unique_name("CORAL").replace("-", "").upper()
    kb_id = _ingested_knowledge_base(
        ctx, f"The tide almanac for Gullhaven records that the harbour beacon code is {beacon}.")
    question = "What is the harbour beacon code recorded in the Gullhaven tide almanac?"

    for iterations in (2, 0):
        events = _stream_events(runtime, kb_id, question, iterations)
        kinds = [next(iter(e)) for e in events]
        assert kinds.count("result") == 1 and kinds[-1] == "result", (
            f"maxAgentIteration={iterations}: the stream must end on its only result event; "
            f"event kinds were {kinds!r}")
        assert set(kinds[:-1]) == {"traceEvent"}, (
            f"maxAgentIteration={iterations}: every event before the result must be a traceEvent "
            f"when generateResponse is false; got {kinds!r}")

        steps = _steps(events)
        assert steps, f"maxAgentIteration={iterations}: the stream carried no traceEvent; kinds {kinds!r}"
        for step in {s for s, _ in steps}:
            statuses = [st for s, st in steps if s == step]
            assert statuses[-1] == "SUCCEEDED", (
                f"maxAgentIteration={iterations}: step {step!r} must end SUCCEEDED before the result; "
                f"its statuses in order were {statuses!r}")
            assert "FAILED" not in statuses, (
                f"maxAgentIteration={iterations}: step {step!r} reported FAILED: {statuses!r}")
        if iterations == 0:
            planned = [s for s, _ in steps if s == "Planning"]
            assert not planned, f"zero iterations must run no Planning step; trace was {steps!r}"

        traced = [
            item.get("content", {}).get("text", "")
            for e in events if "traceEvent" in e
            for item in e["traceEvent"]["attributes"].get("retrievalResponse", [])
        ]
        assert any(beacon in text for text in traced), (
            f"maxAgentIteration={iterations}: a retrieval trace must carry the ingested chunk naming "
            f"{beacon!r}; the traced retrieval texts were {traced!r}")
        results = [r["content"].get("text", "") for r in events[-1]["result"]["results"]]
        assert any(beacon in text for text in results), (
            f"maxAgentIteration={iterations}: the result event must return the ingested chunk "
            f"naming {beacon!r}; result texts were {results!r}")

    found = runtime.retrieve(knowledgeBaseId=kb_id, retrievalQuery={"text": question})["retrievalResults"]
    texts = [r["content"].get("text", "") for r in found]
    assert any(beacon in text for text in texts), (
        f"Retrieve on the same knowledge base must return the chunk naming {beacon!r} that the "
        f"stream returned; it returned {texts!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
