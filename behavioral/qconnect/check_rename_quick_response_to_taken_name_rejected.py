"""rename-quick-response-to-taken-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-quick-response-to-taken-name-rejected"
GROUP = "quick-responses"
SERVICES = ["qconnect"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _wait_for(read, done, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _make(ctx, qc, kb_id: str, name: str, text: str) -> str:
    qr_id = qc.create_quick_response(
        knowledgeBaseId=kb_id, name=name, content={"content": text}, tags={"sim2real": CHECK}
    )["quickResponse"]["quickResponseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id)["quickResponse"]["status"],
              lambda s: s == "CREATED", "quick response CREATED")
    return qr_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateQuickResponse refuses to rename a quick response to a name another one in the same
    knowledge base holds, keeps the old name, and accepts a rename to an unused name.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"), knowledgeBaseType="QUICK_RESPONSES", tags={"sim2real": CHECK}
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _wait_for(lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
              lambda s: s == "ACTIVE", "knowledge base ACTIVE")

    held = ctx.unique_name("sim2real-qc-greet-")
    mover = ctx.unique_name("sim2real-qc-bye-")
    _make(ctx, qc, kb_id, held, "Hello, how can I help?")
    mover_id = _make(ctx, qc, kb_id, mover, "Thanks for contacting us.")

    code, message = _refusal(
        lambda: qc.update_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id, name=held)
    )
    assert (code, message) == ("ConflictException", "Name is already in use"), (
        f"renaming onto a taken name answered {code!r}: {message!r}"
    )
    kept = qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id)["quickResponse"]
    assert kept["name"] == mover, f"refused rename still changed the name to {kept['name']!r}"

    fresh = ctx.unique_name("sim2real-qc-farewell-")
    qc.update_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id, name=fresh)
    renamed = _wait_for(
        lambda: qc.get_quick_response(knowledgeBaseId=kb_id, quickResponseId=mover_id)["quickResponse"],
        lambda q: q["status"] == "CREATED" and q["name"] == fresh, "the rename to an unused name",
    )
    assert renamed["contents"]["plainText"]["content"] == "Thanks for contacting us.", (
        f"rename altered the content to {renamed['contents']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
