"""send-message-signed-twenty-minutes-ago-rejected."""
from __future__ import annotations

import datetime
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-signed-twenty-minutes-ago-rejected"
GROUP = "request-signing"
SERVICES = ["qconnect"]

_STAMP = "%Y%m%dT%H%M%SZ"
_UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"


class _SignedAt(SigV4Auth):
    """SigV4 whose X-Amz-Date is a chosen instant instead of the local clock."""

    def __init__(self, credentials, service_name, region_name, when):
        super().__init__(credentials, service_name, region_name)
        self._when = when

    def add_auth(self, request):
        request.context["timestamp"] = self._when.strftime(_STAMP)
        self._modify_request_before_signing(request)
        canonical = self.canonical_request(request)
        to_sign = self.string_to_sign(request, canonical)
        self._inject_signature_to_request(request, self.signature(to_sign, request))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _send(ctx, qc, path, text, when):
    """POST a TEXT SendMessage signed at ``when``; returns (status, headers, parsed body)."""
    base = ctx.service_url(f"https://wisdom.{ctx.region}.amazonaws.com")
    body = json.dumps({"type": "TEXT", "message": {"value": {"text": {"value": text}}}}).encode()
    req = AWSRequest(
        method="POST", url=base + path, data=body, headers={"Content-Type": "application/json"}
    )
    _SignedAt(
        qc._request_signer._credentials, qc.meta.service_model.signing_name, ctx.region, when
    ).add_auth(req)
    prepared = req.prepare()
    raw = urllib.request.Request(
        prepared.url, data=body, method="POST", headers=dict(prepared.headers)
    )
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(raw, timeout=30, context=tls) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, json.loads(exc.read())


def _assert_expired(answer, signed_at, label):
    """The answer is the expired-signature refusal, its message naming the request's own date."""
    status, headers, body = answer
    assert status == 403, f"{label}: status {status!r}, body {body!r}"
    code = headers.get("x-amzn-errortype", "").split(":")[0]
    assert code == "InvalidSignatureException", f"{label}: error type {code!r}, body {body!r}"
    message = body.get("message", "")
    # The message names the request's own date, the window's start and the server clock.
    found = re.fullmatch(
        r"Signature expired: (\d{8}T\d{6}Z) is now earlier than (\d{8}T\d{6}Z) "
        r"\((\d{8}T\d{6}Z) - 5 min\.\)",
        message,
    )
    assert found, f"{label}: message {message!r} is not the expired-signature wording"
    assert found.group(1) == signed_at.strftime(_STAMP), (
        f"{label}: message names {found.group(1)!r}, the request was signed {signed_at:{_STAMP}}"
    )
    server = datetime.datetime.strptime(found.group(3), _STAMP)
    start = datetime.datetime.strptime(found.group(2), _STAMP)
    assert server - start == datetime.timedelta(minutes=5), (
        f"{label}: window start {start} is not 5 min before the server clock {server}"
    )


def _uuid(value, what):
    """``value`` is a lowercase UUID, the format the service mints its ids in."""
    assert isinstance(value, str) and re.fullmatch(_UUID, value), f"{what} {value!r} is not a UUID"
    return value


def _customer_messages(qc, assistant, session):
    """Every (messageId, text) the session holds from the CUSTOMER participant."""
    found, token = [], None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = qc.list_messages(assistantId=assistant, sessionId=session, **kwargs)
        found += [
            (m["messageId"], m["value"]["text"]["value"])
            for m in page.get("messages", [])
            if m.get("participant") == "CUSTOMER"
        ]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A SendMessage signed 20 or 10 minutes in the past is refused as an expired signature and
    never enters the session, while the same request signed now is accepted and recorded.
    """
    qc = ctx.client("qconnect")
    assistant = qc.create_assistant(
        name=ctx.unique_name("sim2real-behav-qc-"), type="AGENT", tags={"sim2real": CHECK}
    )["assistant"]["assistantId"]
    _uuid(assistant, "assistantId")
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_assistant(assistantId=assistant), "ResourceNotFoundException")
    )
    kb = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-qckb-"), knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    _uuid(kb, "knowledgeBaseId")
    ctx.on_cleanup(
        _teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb), "ResourceNotFoundException")
    )
    qc.create_assistant_association(
        assistantId=assistant, associationType="KNOWLEDGE_BASE", association={"knowledgeBaseId": kb}
    )
    session = qc.create_session(
        assistantId=assistant, name=ctx.unique_name("sim2real-behav-qcs-")
    )["session"]["sessionId"]
    _uuid(session, "sessionId")
    path = f"/assistants/{assistant}/sessions/{session}/message"

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    for minutes in (20, 10):
        signed_at = now - datetime.timedelta(minutes=minutes)
        answer = _send(ctx, qc, path, f"Stale question {minutes}", signed_at)
        _assert_expired(answer, signed_at, f"signed {minutes} min ago")

    status, _, body = _send(ctx, qc, path, "What are your opening hours?", now)
    assert status == 200, f"the same request signed now answered {status!r}: {body!r}"
    message_id = _uuid(body.get("requestMessageId"), "requestMessageId")
    assert body.get("nextMessageToken"), f"no nextMessageToken in {body!r}"

    for _ in range(15):
        seen = _customer_messages(qc, assistant, session)
        if any(mid == message_id for mid, _ in seen):
            break
        time.sleep(2)
    assert seen == [(message_id, "What are your opening hours?")], (
        f"customer messages in the session were {seen!r}; expected only the request signed now"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
