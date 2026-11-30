"""ingest-documents-into-absent-data-source-or-knowledge-base-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingest-documents-into-absent-data-source-or-knowledge-base-rejected"
GROUP = "knowledge-base-documents"
SERVICES = ["bedrock-agent"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024
# Document states after which no ingest or delete request still holds the data source.
_SETTLED = {"INDEXED", "PARTIALLY_INDEXED", "FAILED", "METADATA_PARTIALLY_INDEXED",
            "METADATA_UPDATE_FAILED", "IGNORED", "NOT_FOUND"}


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _absent_id() -> str:
    """A well-formed knowledge base or data source id ([0-9A-Z]{10}) that nothing was given."""
    return uuid.uuid4().hex[:10].upper()


def _text_document(doc_id: str, text: str) -> dict:
    return {"content": {"dataSourceType": "CUSTOM", "custom": {
        "customDocumentIdentifier": {"id": doc_id},
        "sourceType": "IN_LINE",
        "inlineContent": {"type": "TEXT", "textContent": {"data": text}},
    }}}


def _undo(fn, *gone_codes: str):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise
    return run_undo


def _until_absent(read, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException; raise when the budget runs out."""
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise RuntimeError(f"{what} still exists {budget_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_when_free(delete, what: str) -> None:
    """Delete, waiting out a document request still running against it (bounded backoff)."""
    pause = 2.0
    for attempt in range(8):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            busy = code == "ValidationException" and "request" in exc.response["Error"].get("Message", "")
            if not busy or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise RuntimeError(f"{what} could not be deleted")


def _documents(ba, kb_id: str, ds_id: str) -> dict:
    """Every document the data source tracks, by custom id, with its status."""
    found, token = {}, None
    while True:
        kwargs = {"knowledgeBaseId": kb_id, "dataSourceId": ds_id, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = ba.list_knowledge_base_documents(**kwargs)
        for detail in page["documentDetails"]:
            found[detail["identifier"]["custom"]["id"]] = detail["status"]
        token = page.get("nextToken")
        if not token:
            return found


def _settle(ba, kb_id: str, ds_id: str, budget_s: float = 240.0) -> dict:
    """Poll until every tracked document is in a settled state; raise when the budget runs out."""
    deadline, pause = time.monotonic() + budget_s, 2.0
    while True:
        docs = _documents(ba, kb_id, ds_id)
        if all(status in _SETTLED for status in docs.values()):
            return docs
        if time.monotonic() > deadline:
            raise AssertionError(f"documents never settled within {budget_s:.0f}s: {docs!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _knowledge_base(ctx, ba, held: dict) -> str:
    """An ACTIVE vector knowledge base on an S3 Vectors index, with its role and store."""
    ident = ctx.client("sts").get_caller_identity()
    account, partition = ident["Account"], ident["Arn"].split(":")[1]
    iam, s3v = ctx.client("iam"), ctx.client("s3vectors")
    model_arn = f"arn:{partition}:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"

    def _while_kb_gone(fn):
        # The store and role stay while the knowledge base may still use them.
        def guarded() -> None:
            if held["kb"]:
                raise RuntimeError("knowledge base not confirmed deleted; its store and role are kept")
            fn()
        return guarded

    role = ctx.unique_name("sim2real-kbing-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_while_kb_gone(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")))

    bucket = ctx.unique_name("sim2real-kbing-vec-").lower()
    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_while_kb_gone(_undo(
        lambda: s3v.delete_vector_bucket(vectorBucketName=bucket), "NotFoundException")))
    index = "notes"
    s3v.create_index(vectorBucketName=bucket, indexName=index, dataType="float32",
                     dimension=_DIMENSION, distanceMetric="cosine")
    ctx.on_cleanup(_while_kb_gone(_undo(
        lambda: s3v.delete_index(vectorBucketName=bucket, indexName=index), "NotFoundException")))
    bucket_arn = f"arn:{partition}:s3vectors:{ctx.region}:{account}:bucket/{bucket}"
    index_arn = f"{bucket_arn}/index/{index}"

    iam.put_role_policy(RoleName=role, PolicyName="embed-and-store", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
            {"Effect": "Allow", "Action": [
                "s3vectors:GetIndex", "s3vectors:PutVectors", "s3vectors:GetVectors",
                "s3vectors:QueryVectors", "s3vectors:DeleteVectors", "s3vectors:ListVectors"],
             "Resource": [bucket_arn, index_arn]},
        ]}))
    ctx.on_cleanup(_while_kb_gone(_undo(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="embed-and-store"), "NoSuchEntity")))

    kb_id, last, pause = None, None, 1.0
    for _ in range(10):
        # A role just created can be refused until IAM has propagated it.
        try:
            kb_id = ba.create_knowledge_base(
                name=ctx.unique_name("sim2real-kbing-kb-"), roleArn=role_arn,
                knowledgeBaseConfiguration={"type": "VECTOR", "vectorKnowledgeBaseConfiguration": {
                    "embeddingModelArn": model_arn}},
                storageConfiguration={"type": "S3_VECTORS", "s3VectorsConfiguration": {
                    "vectorBucketArn": bucket_arn, "indexArn": index_arn}},
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            last = exc
            time.sleep(pause)
            pause = min(pause * 1.6, 8.0)
    assert kb_id, f"CreateKnowledgeBase never accepted the new role: {last!r}"
    held["kb"] = True

    def _drop_kb() -> None:
        _delete_when_free(lambda: ba.delete_knowledge_base(knowledgeBaseId=kb_id), "knowledge base")
        _until_absent(lambda: ba.get_knowledge_base(knowledgeBaseId=kb_id), "knowledge base")
        held["kb"] = False

    ctx.on_cleanup(_drop_kb)

    deadline = time.monotonic() + 180.0
    while True:
        status = ba.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
        if status == "ACTIVE":
            return kb_id
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"knowledge base did not become ACTIVE: status {status!r}")
        time.sleep(2)


def _custom_data_source(ctx, ba, kb_id: str) -> str:
    ds_id = ba.create_data_source(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-kbing-ds-"),
        dataSourceConfiguration={"type": "CUSTOM"},
    )["dataSource"]["dataSourceId"]

    def _drop_ds() -> None:
        _settle(ba, kb_id, ds_id)
        _delete_when_free(
            lambda: ba.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id), "data source")
        _until_absent(lambda: ba.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
                      "data source")

    ctx.on_cleanup(_drop_ds)
    return ds_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Ingesting into a data source or knowledge base id that does not exist is refused as not
    found, naming that id, while the same documents ingest into the live pair and get indexed."""
    ba = ctx.client("bedrock-agent")
    held = {"kb": False}
    kb_id = _knowledge_base(ctx, ba, held)
    ds_id = _custom_data_source(ctx, ba, kb_id)

    accepted = ba.ingest_knowledge_base_documents(
        knowledgeBaseId=kb_id, dataSourceId=ds_id,
        documents=[_text_document("live-pair", "Harbour tide tables are posted at dawn.")],
    )["documentDetails"]
    assert [d["identifier"]["custom"]["id"] for d in accepted] == ["live-pair"], (
        f"the live pair should accept and echo document 'live-pair', got {accepted!r}")

    missing_ds = _absent_id()
    got = _refusal(lambda: ba.ingest_knowledge_base_documents(
        knowledgeBaseId=kb_id, dataSourceId=missing_ds,
        documents=[_text_document("no-such-source", "Harbour tide tables are posted at dawn.")],
    ))
    assert got == ("ResourceNotFoundException", f"DataSource with id {missing_ds} is not found.", 404), (
        f"ingesting into an absent data source of a live knowledge base gave {got!r}")

    missing_kb = _absent_id()
    got = _refusal(lambda: ba.ingest_knowledge_base_documents(
        knowledgeBaseId=missing_kb, dataSourceId=ds_id,
        documents=[_text_document("no-such-base", "Harbour tide tables are posted at dawn.")],
    ))
    assert got == ("ResourceNotFoundException", f"KnowledgeBase with id {missing_kb} is not found.", 404), (
        f"ingesting through an absent knowledge base id with a live data source id gave {got!r}")

    got = _refusal(lambda: ba.list_knowledge_base_documents(
        knowledgeBaseId=kb_id, dataSourceId=missing_ds))
    assert got == ("ResourceNotFoundException", f"DataSource with id {missing_ds} is not found.", 404), (
        f"listing the documents of the absent data source gave {got!r}")

    settled = _settle(ba, kb_id, ds_id)
    assert settled == {"live-pair": "INDEXED"}, (
        f"the live data source should hold only the accepted document, indexed; got {settled!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
