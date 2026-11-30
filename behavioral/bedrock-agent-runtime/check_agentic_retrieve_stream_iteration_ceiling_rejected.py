"""agentic-retrieve-stream-iteration-ceiling-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-iteration-ceiling-rejected"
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

    bucket = ctx.unique_name("sim2real-agceil-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "logbook/keepers.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=sentence.encode("utf-8"), ContentType="text/plain")
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey"))

    role = ctx.unique_name("sim2real-agceil-kb-")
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
                name=ctx.unique_name("sim2real-agceil-"),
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
        name=ctx.unique_name("sim2real-agceil-"),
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


def _refusal(fn):
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    raise AssertionError(f"expected a refusal, but the stream completed with {len(result)} events")


def _result_texts(events: list[dict]) -> list[str]:
    return [r["content"].get("text", "") for e in events if "result" in e for r in e["result"]["results"]]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AgenticRetrieveStream on a real knowledge base accepts maxAgentIteration=5 and refuses 6, the
    first value past the ceiling, with a ValidationException naming both numbers.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_AgenticRetrieveStream.html
    """
    runtime = ctx.client("bedrock-agent-runtime")
    lantern = ctx.unique_name("AMBER").replace("-", "").upper()
    kb_id = _ingested_knowledge_base(
        ctx, f"The Saltmere keepers' logbook states that the lantern room key is tagged {lantern}.")
    question = "How is the lantern room key tagged in the Saltmere keepers' logbook?"

    at_limit = _stream_events(runtime, kb_id, question, 5)
    assert next(iter(at_limit[-1])) == "result", (
        f"maxAgentIteration=5 must complete on a result event; event kinds were "
        f"{[next(iter(e)) for e in at_limit]!r}")
    assert any(lantern in t for t in _result_texts(at_limit)), (
        f"maxAgentIteration=5 must return the ingested chunk naming {lantern!r}; result texts were "
        f"{_result_texts(at_limit)!r}")

    code, message, status = _refusal(lambda: _stream_events(runtime, kb_id, question, 6))
    assert code == "ValidationException", f"maxAgentIteration=6 was refused with {code!r}: {message!r}"
    assert message == "The max number of agent iterations (6) exceeds the maximum allowed (5).", (
        f"maxAgentIteration=6 refusal message was {message!r}")
    assert status == 400, f"maxAgentIteration=6 refusal carried HTTP status {status!r}, not 400"

    # These reads prove only that the knowledge base is unaffected by the refusal; the refusal
    # itself is graded by its code, exact message and HTTP status above.
    again = _stream_events(runtime, kb_id, question, 5)
    assert any(lantern in t for t in _result_texts(again)), (
        f"after the refusal, maxAgentIteration=5 must still return the chunk naming {lantern!r}; "
        f"result texts were {_result_texts(again)!r}")
    found = runtime.retrieve(knowledgeBaseId=kb_id, retrievalQuery={"text": question})["retrievalResults"]
    texts = [r["content"].get("text", "") for r in found]
    assert any(lantern in t for t in texts), (
        f"Retrieve must still serve the chunk naming {lantern!r} after the refused request, so the "
        f"knowledge base is unaffected; it returned {texts!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
