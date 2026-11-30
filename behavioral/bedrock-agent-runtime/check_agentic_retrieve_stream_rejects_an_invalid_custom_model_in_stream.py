"""agentic-retrieve-stream-rejects-an-invalid-custom-model-in-stream."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "agentic-retrieve-stream-rejects-an-invalid-custom-model-in-stream"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_PLANNER = "amazon.nova-lite-v1:0"
_ABSENT_MODEL = "amazon.sim2real-absent-v1:0"
_KEY = "harbor-timetable.txt"
_MARKER = "pier nine"
_TEXT = (
    "Lumen Harbor timetable. The Lumen Harbor ferry leaves at 07:40 every Tuesday from "
    f"{_MARKER}. Tickets are sold only at the harbor kiosk."
)
_QUESTION = "From which pier does the Lumen Harbor ferry leave on Tuesdays?"
_KB_WAIT_S = 840
_ID_RE = re.compile(r"^[0-9a-zA-Z]{10}$")
_ROLE_NOT_READY = "unable to assume the given role"


def _ignore_missing(undo, *codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's own not-found codes as done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _until(read, done, what: str, wait_s: float):
    """Poll ``read`` until ``done`` holds, backing off from 1 s to 15 s between reads; raise naming
    the last value when ``wait_s`` runs out."""
    stop = time.monotonic() + wait_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {wait_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _status_or_gone(read):
    """``read()``'s status, or ``"GONE"`` once the resource answers ResourceNotFoundException."""

    def go():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "GONE"
            raise

    return go


def _knowledge_base(ctx) -> str:
    """A managed knowledge base over one ingested text object in the check's own bucket."""
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    name = ctx.unique_name("sim2real-agret-")

    if ctx.region == "us-east-1":
        # us-east-1 takes no LocationConstraint; every other Region requires its own name.
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key=_KEY, Body=_TEXT.encode("utf-8"), ContentType="text/plain")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=name, Key=_KEY))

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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="kb-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _ignore_missing(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="kb-access"), "NoSuchEntity"
        )
    )

    kb_id = None
    for attempt in range(8):
        # A just-created role is refused as unassumable until IAM has propagated it.
        try:
            kb_id = agent.create_knowledge_base(
                name=name, roleArn=role_arn, tags={"sim2real": CHECK},
                knowledgeBaseConfiguration={
                    "type": "MANAGED",
                    "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
                },
            )["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            unassumable = (exc.response["Error"]["Code"] == "ValidationException"
                           and _ROLE_NOT_READY in exc.response["Error"]["Message"])
            if not unassumable or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert _ID_RE.match(kb_id), f"knowledge base id {kb_id!r} is not 10 alphanumerics"
    kb_state = _status_or_gone(
        lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    )

    def drop_kb(kb=kb_id) -> None:
        _ignore_missing(lambda: agent.delete_knowledge_base(knowledgeBaseId=kb),
                        "ResourceNotFoundException")()
        _until(kb_state, lambda s: s == "GONE", "knowledge base delete", _KB_WAIT_S)

    ctx.on_cleanup(drop_kb)
    ready = _until(kb_state, lambda s: s in ("ACTIVE", "FAILED"), "knowledge base create", _KB_WAIT_S)
    assert ready == "ACTIVE", f"knowledge base reached {ready!r}, expected ACTIVE"

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id, name=name,
        dataSourceConfiguration={
            "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
            "managedKnowledgeBaseConnectorConfiguration": {
                "connectorParameters": {
                    "type": "S3",
                    "version": "1",
                    "connectionConfiguration": {"bucketName": name,
                                                "bucketOwnerAccountId": ctx.account},
                    "deletionProtectionConfiguration": {"enableDeletionProtection": False},
                },
            },
        },
    )["dataSource"]["dataSourceId"]
    assert _ID_RE.match(ds_id), f"data source id {ds_id!r} is not 10 alphanumerics"
    ds_state = _status_or_gone(
        lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"]
    )

    def drop_ds(kb=kb_id, ds=ds_id) -> None:
        _ignore_missing(lambda: agent.delete_data_source(knowledgeBaseId=kb, dataSourceId=ds),
                        "ResourceNotFoundException")()
        _until(ds_state, lambda s: s == "GONE", "data source delete", _KB_WAIT_S)

    ctx.on_cleanup(drop_ds)
    _until(ds_state, lambda s: s == "AVAILABLE", "data source create", _KB_WAIT_S)

    job_id = agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)["ingestionJob"][
        "ingestionJobId"
    ]
    assert _ID_RE.match(job_id), f"ingestion job id {job_id!r} is not 10 alphanumerics"
    job = _until(
        lambda: agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"],
        lambda j: j["status"] in ("COMPLETE", "FAILED", "STOPPED"),
        "ingestion job",
        _KB_WAIT_S,
    )
    assert job["status"] == "COMPLETE", (
        f"ingestion of the one text object ended {job['status']!r}: {job.get('failureReasons')!r}"
    )
    return kb_id


def _retrieve(runtime, kb_id: str, model_arn: str) -> dict:
    """One agentic retrieval with an explicitly named planning model, read to the stream's end."""
    resp = runtime.agentic_retrieve_stream(
        messages=[{"role": "user", "content": {"text": _QUESTION}}],
        retrievers=[{"configuration": {"knowledgeBase": {"knowledgeBaseId": kb_id}}}],
        agenticRetrieveConfiguration={
            "maxAgentIteration": 1,
            "foundationModelType": "CUSTOM",
            "foundationModelConfiguration": {
                "type": "BEDROCK_FOUNDATION_MODEL",
                "bedrockFoundationModelConfiguration": {"modelConfiguration": {"modelArn": model_arn}},
            },
        },
    )
    seen = {"status": resp["ResponseMetadata"]["HTTPStatusCode"], "members": [], "said": "",
            "results": [], "error": None}
    try:
        for event in resp["stream"]:
            for member, body in event.items():
                seen["members"].append(member)
                if member == "responseEvent":
                    seen["said"] += body["text"]
                elif member == "result":
                    seen["results"].append(body)
    except EventStreamError as exc:
        seen["error"] = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return seen


def _assert_answered(seen: dict, kb_id: str, leg: str) -> None:
    """The stream ended cleanly with one result drawn from the knowledge base and its answer."""
    assert seen["error"] is None, f"{leg}: the stream ended in error {seen['error']!r}"
    assert len(seen["results"]) == 1, (
        f"{leg}: expected one result event, got members {seen['members']!r}"
    )
    result = seen["results"][0]
    from_kb = [r for r in result["results"] if r["sourceRetriever"]["identifier"] == kb_id]
    assert any(_MARKER in r["content"]["text"] for r in from_kb), (
        f"{leg}: no result from the knowledge base carries {_MARKER!r}: {result['results']!r}"
    )
    answer = result["generatedResponse"]["answer"]
    assert answer.strip() and seen["said"] == answer, (
        f"{leg}: streamed response text {seen['said']!r} must equal the result's answer {answer!r}"
    )


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Agentic retrieval with a custom planning model that does not exist opens the stream and ends
    it with a validationException event before any result, while a real model streams a result
    whose answer is the streamed response text."""
    runtime = ctx.client("bedrock-agent-runtime")
    kb_id = _knowledge_base(ctx)
    real = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_PLANNER}"
    absent = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_ABSENT_MODEL}"

    _assert_answered(_retrieve(runtime, kb_id, real), kb_id, "existing model")

    refused = _retrieve(runtime, kb_id, absent)
    assert refused["status"] == 200, (
        f"the refusal must arrive inside the stream, after HTTP {refused['status']!r}; expected 200"
    )
    expected = (
        "validationException",
        "An error occurred (ValidationException) when calling the ConverseStream operation: "
        "The provided model identifier is invalid.",
    )
    assert refused["error"] == expected, (
        f"expected the stream to end with {expected!r}; got {refused['error']!r} after members "
        f"{refused['members']!r}"
    )
    early = [m for m in refused["members"] if m in ("result", "responseEvent")]
    assert not early, f"no result or response text may stream before the refusal; got {early!r}"

    _assert_answered(_retrieve(runtime, kb_id, real), kb_id, "existing model after the refusal")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
