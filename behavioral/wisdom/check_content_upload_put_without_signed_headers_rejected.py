"""content-upload-put-without-signed-headers-rejected."""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "content-upload-put-without-signed-headers-rejected"
GROUP = "data-plane"
SERVICES = ["wisdom"]

# knowledgeBaseId and contentId follow the model's Uuid pattern.
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _uuid(value, what: str) -> str:
    """Return ``value`` once it matches the Uuid pattern; a mismatch names its type and length."""
    assert isinstance(value, str) and _UUID.match(value), (
        f"{what} does not match the Uuid pattern: {type(value).__name__} of "
        f"{len(value) if isinstance(value, str) else 0} chars"
    )
    return value


def _sized(value, what: str, longest: int) -> str:
    """Return ``value`` once it is a string of 1 to ``longest`` chars, its length in the model."""
    assert isinstance(value, str) and 1 <= len(value) <= longest, (
        f"{what} is a {type(value).__name__} outside 1 to {longest} chars"
    )
    return value

def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure except the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _put(ctx, url: str, body: bytes, headers: dict) -> tuple[int, bytes]:
    """PUT ``body`` to a published upload URL; return the status and the response body."""
    target, routing = ctx.endpoint_route(url)
    request = urllib.request.Request(target, data=body, method="PUT", headers={**headers, **routing})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _xml_error(payload: bytes) -> tuple[str, str]:
    root = ET.fromstring(payload)
    return root.findtext("Code") or "", root.findtext("Message") or ""


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The presigned upload URL refuses a PUT that leaves out the headers StartContentUpload said to
    include, and the same URL then accepts the PUT that carries them, which is what content serves.
    """
    wisdom = ctx.client("wisdom")
    kb_id = _uuid(wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-kb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"], "knowledgeBaseId")
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                  "ResourceNotFoundException")
    )

    slot = wisdom.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    upload_id = _sized(slot["uploadId"], "uploadId", 1200)
    required = slot["headersToInclude"]
    assert required, "StartContentUpload returned no headers to include"

    refused_body = f"unsigned attempt {uuid.uuid4().hex}".encode()
    status, payload = _put(ctx, slot["url"], refused_body, {})
    assert status == 403, f"PUT without the signed headers answered {status!r}, expected 403"
    got = _xml_error(payload)
    assert got == (
        "SignatureDoesNotMatch",
        "The request signature we calculated does not match the signature you provided. "
        "Check your key and signing method.",
    ), f"PUT without the signed headers was refused with {got!r}"

    accepted_body = f"signed attempt {uuid.uuid4().hex}".encode()
    status, _ = _put(ctx, slot["url"], accepted_body, required)
    assert status == 200, f"PUT with the signed headers answered {status!r}, expected 200"

    content_id = _uuid(wisdom.create_content(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-behav-doc-"),
        uploadId=upload_id,
        tags={"sim2real": CHECK},
    )["content"]["contentId"], "contentId")
    ctx.on_cleanup(
        _teardown(lambda: wisdom.delete_content(knowledgeBaseId=kb_id, contentId=content_id),
                  "ResourceNotFoundException")
    )

    deadline = time.monotonic() + 120
    while True:
        content = wisdom.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"]
        if content["status"] == "ACTIVE":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"content stayed {content['status']!r} for 120s, expected ACTIVE")
        time.sleep(2)

    target, routing = ctx.endpoint_route(content["url"])
    with urllib.request.urlopen(urllib.request.Request(target, headers=routing), timeout=30) as r:
        served = r.read()
    assert served == accepted_body, (
        f"content served {served!r}, expected the accepted upload {accepted_body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
