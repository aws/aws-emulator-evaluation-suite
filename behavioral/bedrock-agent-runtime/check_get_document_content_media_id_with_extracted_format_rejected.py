"""get-document-content-media-id-with-extracted-format-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-document-content-media-id-with-extracted-format-rejected"
GROUP = "knowledge-base-documents"
SERVICES = ["bedrock-agent-runtime"]

_BODY = "Orchard ledger: the north row holds forty-two pear trees and nine quince trees."
_MEDIA_ID = "c0ffee00-1234-4abc-8def-00000000beef"
# A managed knowledge base finishes deleting in the background, about ten minutes after the call.
_KB_GONE_WAIT_S = 840


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the time the check has left less ``reserve_s``, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


@tags("dp:endpoint", "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDocumentContent serves an ingested document as RAW and as EXTRACTED JSON, and refuses
    EXTRACTED together with a mediaId, and an output format outside RAW|EXTRACTED, with
    ValidationException; the document stays readable after both refusals.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_GetDocumentContent.html
    """
    rt = ctx.client("bedrock-agent-runtime")
    kb_id, ds_id, doc_id = _knowledge_base_with_document(ctx)
    where = {"knowledgeBaseId": kb_id, "dataSourceId": ds_id, "documentId": doc_id}

    raw = _first_content(rt, where)
    raw_bytes = _fetch(ctx, raw["presignedUrl"])
    assert raw_bytes.decode("utf-8") == _BODY, f"RAW content differs from what was ingested: {raw_bytes!r}"
    assert raw["documentContentLength"] == len(raw_bytes), (
        f"documentContentLength {raw['documentContentLength']!r} != downloaded size {len(raw_bytes)}"
    )

    extracted = rt.get_document_content(outputFormat="EXTRACTED", **where)
    assert extracted["mimeType"] == "application/json", (
        f"EXTRACTED mimeType should be application/json, got {extracted['mimeType']!r}"
    )
    parsed = json.loads(_fetch(ctx, extracted["presignedUrl"]))
    assert "forty-two pear trees" in json.dumps(parsed), f"EXTRACTED JSON lacks the document text: {parsed!r}"

    got = _refusal(lambda: _with_media_id(rt, _MEDIA_ID).get_document_content(outputFormat="EXTRACTED", **where))
    assert got == ("ValidationException", "OutputFormat EXTRACTED cannot be used when mediaId is supplied"), (
        f"EXTRACTED with a mediaId: expected the documented refusal, got {got!r}"
    )

    got = _refusal(lambda: rt.get_document_content(outputFormat="PLAINTEXT", **where))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value 'PLAINTEXT' at 'outputFormat' failed to satisfy "
        "constraint: Member must satisfy enum value set: [EXTRACTED, RAW]",
    ), f"unknown outputFormat: expected the enum refusal, got {got!r}"

    again = rt.get_document_content(**where)
    assert again["mimeType"] == raw["mimeType"], (
        f"default format should equal RAW after the refusals: {again['mimeType']!r} vs {raw['mimeType']!r}"
    )
    assert _fetch(ctx, again["presignedUrl"]).decode("utf-8") == _BODY, "document changed after refusals"

    agent = ctx.client("bedrock-agent")
    agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    _gone(agent, kb_id, _budget(ctx, _KB_GONE_WAIT_S, 60.0))
    got = _refusal(lambda: rt.get_document_content(outputFormat="RAW", **where))
    assert got == ("ResourceNotFoundException", f"Knowledge Base with id {kb_id} does not exist"), (
        f"a deleted knowledge base should no longer serve its document, got {got!r}"
    )


def _first_content(rt, where):
    """The RAW answer, polled: an INDEXED document's content can take a moment to be served."""
    for attempt in range(10):
        try:
            return rt.get_document_content(outputFormat="RAW", **where)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _with_media_id(rt, media_id):
    """The same client, with mediaId added to the GetDocumentContent JSON body before signing."""

    def add(request, **_):
        body = json.loads(request.body or b"{}")
        body["mediaId"] = media_id
        request.data = json.dumps(body).encode("utf-8")
        if "Content-Length" in request.headers:
            request.headers.replace_header("Content-Length", str(len(request.data)))

    rt.meta.events.register_first("before-sign.bedrock-agent-runtime.GetDocumentContent", add, unique_id="mediaid")
    return _Unregister(rt, add)


class _Unregister:
    """Runs one call with the body hook installed, then removes it."""

    def __init__(self, rt, hook):
        self._rt, self._hook = rt, hook

    def get_document_content(self, **kw):
        try:
            return self._rt.get_document_content(**kw)
        finally:
            self._rt.meta.events.unregister(
                "before-sign.bedrock-agent-runtime.GetDocumentContent", self._hook, unique_id="mediaid"
            )


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is a failure of the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"request was accepted, expected a refusal: {out!r}")


def _ssl_context(verify):
    """An SSLContext honouring ctx.http_verify: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url):
    target, headers = ctx.endpoint_route(url)
    req = urllib.request.Request(target, headers=headers)
    tls = _ssl_context(ctx.http_verify)
    with urllib.request.urlopen(req, timeout=30, context=tls) as resp:  # noqa: S310 - presigned https
        return resp.read()


def _wait_for(read, done, what, budget_s):
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        seen = read()
        if done(seen):
            return seen
        time.sleep(2)
    raise AssertionError(f"{what} not reached in {budget_s}s; last value {seen!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _knowledge_base_with_document(ctx):
    """A managed knowledge base, a custom data source and one indexed inline text document."""
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")

    role = ctx.unique_name("sim2real-gdc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    holder = {}
    ctx.on_cleanup(lambda r=role: _delete_role_after_kb(iam, agent, r, holder))

    kb_name = ctx.unique_name("sim2real-gdc-kb-")
    kb_id = None
    for attempt in range(8):
        try:
            kb_id = agent.create_knowledge_base(
                name=kb_name, roleArn=role_arn,
                description="sim2real document content refusals",
                knowledgeBaseConfiguration={
                    "type": "MANAGED",
                    "managedKnowledgeBaseConfiguration": {"embeddingModelType": "MANAGED"},
                },
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by Bedrock; nothing reports when it is.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    holder["kb"] = kb_id
    ctx.on_cleanup(lambda k=kb_id: _delete_kb(agent, k))
    _wait_for(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s in ("ACTIVE", "FAILED", "DELETE_UNSUCCESSFUL"), "knowledge base ACTIVE", 180)
    status = agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    assert status == "ACTIVE", f"knowledge base ended {status!r}"

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-gdc-ds-"),
        dataSourceConfiguration={
            "type": "MANAGED_KNOWLEDGE_BASE_CONNECTOR",
            "managedKnowledgeBaseConnectorConfiguration": {
                "connectorParameters": {"type": "CUSTOM", "version": "1", "aclEnabled": False}
            },
        },
    )["dataSource"]["dataSourceId"]
    ctx.on_cleanup(_teardown(
        lambda k=kb_id, d=ds_id: agent.delete_data_source(knowledgeBaseId=k, dataSourceId=d),
        "ResourceNotFoundException"))
    ds_status = _wait_for(
        lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"],
        lambda s: s in ("AVAILABLE", "DELETE_UNSUCCESSFUL"), "data source AVAILABLE", 120)
    assert ds_status == "AVAILABLE", f"data source ended {ds_status!r}"

    doc_id = ctx.unique_name("sim2real-gdc-doc-")
    agent.ingest_knowledge_base_documents(
        knowledgeBaseId=kb_id, dataSourceId=ds_id,
        documents=[{"content": {"dataSourceType": "CUSTOM", "custom": {
            "customDocumentIdentifier": {"id": doc_id},
            "sourceType": "IN_LINE",
            "inlineContent": {"type": "TEXT", "textContent": {"data": _BODY}},
        }}}],
    )

    def doc_status():
        rows = agent.get_knowledge_base_documents(
            knowledgeBaseId=kb_id, dataSourceId=ds_id,
            documentIdentifiers=[{"dataSourceType": "CUSTOM", "custom": {"id": doc_id}}],
        )["documentDetails"]
        return rows[0]["status"] if rows else None

    final = _wait_for(doc_status, lambda s: s in ("INDEXED", "FAILED", "IGNORED", "METADATA_UPDATE_FAILED"),
                      "document INDEXED", 240)
    assert final == "INDEXED", f"inline document ended {final!r}"
    return kb_id, ds_id, doc_id


def _gone(agent, kb_id, budget_s):
    """Poll GetKnowledgeBase until it answers not-found; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"knowledge base still present {budget_s:.0f} s after its delete")


def _delete_kb(agent, kb_id):
    """Delete the knowledge base and wait until it is gone, so its role outlives it."""
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(agent, kb_id, _KB_GONE_WAIT_S)


def _delete_role_after_kb(iam, agent, role, holder):
    """Delete the role only once no knowledge base made with it is still deleting."""
    kb_id = holder.get("kb")
    if kb_id:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            raise AssertionError(f"role {role} kept: its knowledge base is still deleting")
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
