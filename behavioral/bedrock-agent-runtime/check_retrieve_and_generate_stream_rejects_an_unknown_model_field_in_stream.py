"""retrieve-and-generate-stream-rejects-an-unknown-model-field-in-stream."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError, EventStreamError

from behavioral_harness import tags

CHECK = "retrieve-and-generate-stream-rejects-an-unknown-model-field-in-stream"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_WRITER = "amazon.nova-lite-v1:0"
_KEY = "harbor-timetable.txt"
_MARKER = "pier nine"
_TEXT = (
    "Lumen Harbor timetable. The Lumen Harbor ferry leaves at 07:40 every Tuesday from "
    f"{_MARKER}. Tickets are sold only at the harbor kiosk."
)
_QUESTION = "From which pier does the Lumen Harbor ferry leave on Tuesdays?"
_PROMPT = (
    "Answer the question in one short sentence using only these search results.\n"
    "<results>\n$search_results$\n</results>\n<question>\n$query$\n</question>"
)
_UNKNOWN_FIELD = "harborKnob"
_ID_RE = re.compile(r"^[0-9a-zA-Z]{10}$")
_ROLE_NOT_READY = "unable to assume the given role"
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_ATTEMPTS_RE = re.compile(r" \(SDK Attempt Count: \d+\)$")
_ANSWER_RE = re.compile(r"\bpier\s+(?:nine|9)\b", re.IGNORECASE)
_KB_WAIT_S = 600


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
    """Poll ``read`` until ``done`` holds; raise naming the last value when ``wait_s`` runs out."""
    stop = time.monotonic() + wait_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {value!r} after {wait_s:.0f}s")
        time.sleep(2)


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
    """A vector knowledge base over one ingested text object; returns its id."""
    s3 = ctx.client("s3")
    s3v = ctx.client("s3vectors")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    name = ctx.unique_name("sim2real-ragval-")

    if ctx.region == "us-east-1":
        # us-east-1 takes no LocationConstraint; every other Region requires its own name.
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key=_KEY, Body=_TEXT.encode("utf-8"), ContentType="text/plain")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=name, Key=_KEY))

    s3v.create_vector_bucket(vectorBucketName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _ignore_missing(lambda: s3v.delete_vector_bucket(vectorBucketName=name), "NotFoundException")
    )
    s3v.create_index(
        vectorBucketName=name, indexName=name, dataType="float32", dimension=1024,
        distanceMetric="cosine", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _ignore_missing(
            lambda: s3v.delete_index(vectorBucketName=name, indexName=name), "NotFoundException"
        )
    )
    vector_bucket_arn = s3v.get_vector_bucket(vectorBucketName=name)["vectorBucket"]["vectorBucketArn"]
    index_arn = s3v.get_index(vectorBucketName=name, indexName=name)["index"]["indexArn"]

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
            {"Effect": "Allow", "Action": "bedrock:InvokeModel",
             "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"]},
            {"Effect": "Allow",
             "Action": ["s3vectors:PutVectors", "s3vectors:GetVectors", "s3vectors:DeleteVectors",
                        "s3vectors:QueryVectors", "s3vectors:GetIndex"],
             "Resource": index_arn},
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
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn":
                            f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}",
                    },
                },
                storageConfiguration={
                    "type": "S3_VECTORS",
                    "s3VectorsConfiguration": {"vectorBucketArn": vector_bucket_arn,
                                               "indexArn": index_arn},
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
        dataSourceConfiguration={"type": "S3", "s3Configuration": {"bucketArn": f"arn:aws:s3:::{name}"}},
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


def _stream(runtime, kb_id: str, model_arn: str, extra_fields: dict | None) -> dict:
    """Open one stream and read it to its end: event members in order, text, any error event."""
    generation = {
        "promptTemplate": {"textPromptTemplate": _PROMPT},
        "inferenceConfig": {"textInferenceConfig": {"temperature": 0, "maxTokens": 200}},
    }
    if extra_fields is not None:
        generation["additionalModelRequestFields"] = extra_fields
    knowledge_base = {"knowledgeBaseId": kb_id, "modelArn": model_arn,
                      "generationConfiguration": generation}
    resp = runtime.retrieve_and_generate_stream(
        input={"text": _QUESTION},
        retrieveAndGenerateConfiguration={
            "type": "KNOWLEDGE_BASE", "knowledgeBaseConfiguration": knowledge_base,
        },
    )
    seen = {"status": resp["ResponseMetadata"]["HTTPStatusCode"], "members": [], "text": "",
            "error": None}
    try:
        for event in resp["stream"]:
            for member, body in event.items():
                seen["members"].append(member)
                if member == "output":
                    seen["text"] += body["text"]
    except EventStreamError as exc:
        seen["error"] = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    return seen


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A field the generation model does not accept opens the stream and then ends it with a
    validationException event before any output, while the same request without it streams an
    answer, so the refusal travels inside the event stream rather than as an HTTP error."""
    runtime = ctx.client("bedrock-agent-runtime")
    kb_id = _knowledge_base(ctx)
    model_arn = f"arn:aws:bedrock:{ctx.region}::foundation-model/{_WRITER}"

    control = _stream(runtime, kb_id, model_arn, None)
    assert control["error"] is None, f"the plain request's stream ended in error {control['error']!r}"
    assert control["members"].count("output") >= 1 and _ANSWER_RE.search(control["text"]), (
        f"the plain request must stream the ingested pier ({_MARKER!r}) as its answer; got members "
        f"{control['members']!r} and text {control['text']!r}"
    )

    refused = _stream(runtime, kb_id, model_arn, {_UNKNOWN_FIELD: 1})
    assert refused["status"] == 200, (
        f"the refusal must arrive inside the stream, after HTTP {refused['status']!r}; expected 200"
    )
    assert refused["error"] is not None, (
        f"the stream with an unknown model field ended without an error event; members "
        f"{refused['members']!r}, text {refused['text']!r}"
    )
    code, message = refused["error"]
    # The model call's request id is checked by shape; the client's own attempt count is dropped.
    shaped = _ATTEMPTS_RE.sub("", _UUID_RE.sub("<request-id>", message))
    expected = (
        "The model returned the following errors: Malformed input request: #: extraneous key "
        f"[{_UNKNOWN_FIELD}] is not permitted, please reformat your input and try again. "
        "(Service: BedrockRuntime, Status Code: 400, Request ID: <request-id>)"
    )
    assert (code, shaped) == ("validationException", expected), (
        f"expected in-stream ('validationException', {expected!r}); got {code!r} with {message!r}"
    )
    assert "output" not in refused["members"], (
        f"no answer text may stream before the refusal; members were {refused['members']!r}"
    )

    again = _stream(runtime, kb_id, model_arn, None)
    assert again["error"] is None and _ANSWER_RE.search(again["text"]), (
        f"after the refusal the plain request must again stream the ingested pier; got members "
        f"{again['members']!r}, text {again['text']!r} and error {again['error']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
