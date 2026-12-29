"""search-message-templates-without-qualifier-filter-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-message-templates-without-qualifier-filter-rejected"
GROUP = "data-plane"
SERVICES = ["qconnect"]
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the search to be refused, but it answered {result!r}")


def _wait_for(read, done, *, what: str, ctx, cap_s: float = 180.0):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when time runs out."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(4.0, pause * 1.5)


def _search_when_indexed(qc, kb_id: str, filters: list[dict]):
    """Search results, or None while a new knowledge base's search index is not yet available."""
    try:
        return _search_ids(qc, kb_id, filters)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == ("ResourceNotFoundException", "Resource not found for search"):
            return None
        raise


def _search_ids(qc, kb_id: str, filters: list[dict]) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"knowledgeBaseId": kb_id, "searchExpression": {"filters": filters}}
        if token:
            kwargs["nextToken"] = token
        page = qc.search_message_templates(**kwargs)
        ids.update(r["messageTemplateId"] for r in page["results"])
        token = page.get("nextToken")
        if not token:
            return ids


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A message template search whose filters omit the qualifier field is refused, while the
    same name filter beside a qualifier filter for the latest version finds exactly that template.
    """
    qc = ctx.client("qconnect")

    kb = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-mtkb-"),
        knowledgeBaseType="MESSAGE_TEMPLATES",
        tags={"sim2real": "search-message-templates"},
    )["knowledgeBase"]
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(
        _teardown(lambda k=kb_id: qc.delete_knowledge_base(knowledgeBaseId=k), "ResourceNotFoundException")
    )
    assert UUID.fullmatch(kb_id), f"knowledge base id {kb_id!r} is not a lowercase UUID"
    kb_arn = f"arn:{qc.meta.partition}:wisdom:{ctx.region}:{ctx.account}:knowledge-base/{kb_id}"
    assert kb["knowledgeBaseArn"] == kb_arn, (
        f"knowledge base ARN {kb['knowledgeBaseArn']!r}, expected {kb_arn!r}"
    )
    status = _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        what="knowledge base ACTIVE",
        ctx=ctx,
    )
    assert status == "ACTIVE", f"message template knowledge base ended {status!r}, expected 'ACTIVE'"

    wanted_name = ctx.unique_name("sim2real-qc-wanted-")
    other_name = ctx.unique_name("sim2real-qc-other-")
    made: dict[str, str] = {}
    for tname, text in ((wanted_name, "Your order has shipped."), (other_name, "Your order is late.")):
        tid = qc.create_message_template(
            knowledgeBaseId=kb_id,
            name=tname,
            channelSubtype="SMS",
            content={"sms": {"body": {"plainText": {"content": text}}}},
            tags={"sim2real": "search-message-templates"},
        )["messageTemplate"]["messageTemplateId"]
        ctx.on_cleanup(
            _teardown(
                lambda t=tid: qc.delete_message_template(knowledgeBaseId=kb_id, messageTemplateId=t),
                "ResourceNotFoundException",
            )
        )
        assert UUID.fullmatch(tid), f"message template id {tid!r} is not a lowercase UUID"
        made[tname] = tid
    assert made[wanted_name] != made[other_name], "two created message templates share one id"

    name_only = [{"name": "name", "operator": "EQUALS", "values": [wanted_name]}]
    by_name = name_only + [{"name": "qualifier", "operator": "EQUALS", "values": ["$LATEST"]}]
    found = _wait_for(
        lambda: _search_when_indexed(qc, kb_id, by_name),
        lambda ids: ids is not None and made[wanted_name] in ids,
        what="the named template in search results",
        ctx=ctx,
    )
    assert found == {made[wanted_name]}, (
        f"a name filter returned {len(found)} template(s); expected only the one named "
        f"(other template present: {made[other_name] in found!r})"
    )

    got = _refusal(lambda: _search_ids(qc, kb_id, name_only))
    assert got == ("ValidationException", "qualifier is a required MessageTemplate filter field"), (
        f"a search with no qualifier filter answered {got!r}"
    )

    again = _search_ids(qc, kb_id, by_name)
    assert again == {made[wanted_name]}, (
        f"after the refused search the name filter returned {len(again)} template(s), expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
