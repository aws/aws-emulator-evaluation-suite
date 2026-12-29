"""create-content-client-token-over-4096-characters-rejected."""
from __future__ import annotations

import ssl
import time
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-content-client-token-over-4096-characters-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]

_TOKEN_MAX = 4096
_DOCUMENT = b"Store hours: Monday to Friday, nine to five. Closed on public holidays.\n"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _token(length: int) -> str:
    """A fresh token of ``length`` characters: a token stays bound to its first request."""
    seed = uuid.uuid4().hex
    return (seed * (length // len(seed) + 1))[:length]


def _content_names(qc, kb_id: str) -> list[str]:
    names: list[str] = []
    for page in qc.get_paginator("list_contents").paginate(knowledgeBaseId=kb_id):
        names.extend(c["name"] for c in page["contentSummaries"])
    return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """CreateContent refuses a clientToken one character past its 4096-character limit with a
    ValidationException and stores nothing, while the same upload under a 4096-character token
    becomes ACTIVE content that serves the uploaded bytes.
    """
    qc = ctx.client("qconnect")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    kb = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-qc-tokkb-"),
        knowledgeBaseType="CUSTOM",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda k=kb_id: qc.delete_knowledge_base(knowledgeBaseId=k),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s == "ACTIVE", "the knowledge base", budget)

    upload = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    put = urllib.request.Request(
        ctx.endpoint_url(upload["url"]), data=_DOCUMENT, method="PUT",
        headers=dict(upload["headersToInclude"]),
    )
    with urllib.request.urlopen(put, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert 200 <= resp.status < 300, f"the upload PUT answered {resp.status}"

    name = ctx.unique_name("sim2real-behav-qc-tok-")
    too_long = _token(_TOKEN_MAX + 1)
    got = _refusal(lambda: qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=upload["uploadId"], clientToken=too_long,
    ))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'clientToken' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_TOKEN_MAX}",
    )
    shown = (got[0], got[1].replace(too_long, f"<the {_TOKEN_MAX + 1}-character token>"))
    assert got == expected, f"a {_TOKEN_MAX + 1}-character clientToken gave {shown!r}"

    stored = _content_names(qc, kb_id)
    assert name not in stored, f"the refused CreateContent still stored content: {stored!r}"

    at_limit = _token(_TOKEN_MAX)
    content = qc.create_content(
        knowledgeBaseId=kb_id, name=name, uploadId=upload["uploadId"], clientToken=at_limit,
        tags={"sim2real": CHECK},
    )["content"]
    content_id = content["contentId"]
    ctx.on_cleanup(_teardown(
        lambda c=content_id: qc.delete_content(knowledgeBaseId=kb_id, contentId=c),
        "ResourceNotFoundException",
    ))
    assert content["name"] == name, f"CreateContent echoed name {content['name']!r}, sent {name!r}"

    final = _wait_for(
        lambda: qc.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"), "the content", budget,
    )
    assert final["status"] == "ACTIVE", f"content under a {_TOKEN_MAX}-character token ended {final['status']!r}"

    fetch = urllib.request.Request(ctx.endpoint_url(final["url"]))
    with urllib.request.urlopen(fetch, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        served = resp.read()
    assert served == _DOCUMENT, f"the content URL served {served!r}, expected the uploaded {_DOCUMENT!r}"

    listed = _wait_for(lambda: _content_names(qc, kb_id), lambda n: name in n,
                       "the content listing", budget)
    assert listed.count(name) == 1, f"ListContents holds {listed.count(name)} entries named {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
