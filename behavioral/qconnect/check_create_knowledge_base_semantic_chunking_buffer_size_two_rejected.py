"""create-knowledge-base-semantic-chunking-buffer-size-two-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-knowledge-base-semantic-chunking-buffer-size-two-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]


_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _uuid(value, what):
    """``value``, asserted to be the lowercase UUID the service returns as a resource id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"the {what} id is {value!r}, expected a UUID"
    return value


def _gone_ok(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _refusal(call, undo_accepted):
    """(code, message) of the ClientError ``call`` raises; an accepted call is undone, then raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    undo_accepted(answer)
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _wait_for(read, done, budget_s):
    """Re-read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"condition not reached within {budget_s}s; last value {value!r}")
        time.sleep(2)


def _chunking(buffer_size):
    return {
        "chunkingConfiguration": {
            "chunkingStrategy": "SEMANTIC",
            "semanticChunkingConfiguration": {
                "maxTokens": 300,
                "bufferSize": buffer_size,
                "breakpointPercentileThreshold": 90,
            },
        }
    }


def _kb_names(qc):
    names = set()
    for page in qc.get_paginator("list_knowledge_bases").paginate():
        names.update(k["name"] for k in page["knowledgeBaseSummaries"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A semantic chunking bufferSize of 1 is kept on the new knowledge base, while 2, one past the
    documented range of 0 to 1, is refused with BadRequestException and creates nothing.
    """
    qc = ctx.client("qconnect")

    kept_name = ctx.unique_name("sim2real-qc-kb-")
    kb = qc.create_knowledge_base(
        name=kept_name,
        knowledgeBaseType="CUSTOM",
        vectorIngestionConfiguration=_chunking(1),
        tags={"sim2real": CHECK},
    )["knowledgeBase"]
    kb_id = _uuid(kb["knowledgeBaseId"], "knowledge base")
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    held = _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda k: k["status"] in ("ACTIVE", "CREATE_FAILED"),
        120,
    )
    assert held["status"] == "ACTIVE", f"the knowledge base settled in {held['status']!r}"
    semantic = held["vectorIngestionConfiguration"]["chunkingConfiguration"]["semanticChunkingConfiguration"]
    assert semantic["bufferSize"] == 1, f"the stored bufferSize is {semantic['bufferSize']!r}, expected 1"

    refused_name = ctx.unique_name("sim2real-qc-kb-")
    got = _refusal(
        lambda: qc.create_knowledge_base(
            name=refused_name,
            knowledgeBaseType="CUSTOM",
            vectorIngestionConfiguration=_chunking(2),
            tags={"sim2real": CHECK},
        ),
        lambda a: ctx.on_cleanup(
            _gone_ok(
                lambda i=a["knowledgeBase"]["knowledgeBaseId"]: qc.delete_knowledge_base(knowledgeBaseId=i),
                "ResourceNotFoundException",
            )
        ),
    )
    assert got == ("BadRequestException", "Invalid request body"), f"a bufferSize of 2 gave {got!r}"

    names = _wait_for(lambda: _kb_names(qc), lambda n: kept_name in n, 120)
    assert refused_name not in names, "the refused knowledge base name is listed beside the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
