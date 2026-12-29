"""template-catalog-item-link-over-32767-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "template-catalog-item-link-over-32767-chars-rejected"
GROUP = "message-templates"
SERVICES = ["qconnect"]

LINK_LIMIT = 32767
_BODY = {"email": {"subject": "Picked for you", "body": {"plainText": {"content": "New arrivals"}}}}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn, on_created):
    """``(code, message)`` of the refusal; an acceptance is cleaned up and raised."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    on_created(made)
    raise AssertionError(f"the request was accepted: {made.get('messageTemplate', made)!r}")


def _wait_active(qc, kb_id, ctx) -> str:
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
        if status == "ACTIVE" or time.monotonic() > deadline:
            return status
        time.sleep(2)


def _defaults(link: str) -> dict:
    item = {"id": "sku-100", "name": "Trail shoe", "link": link}
    return {"customerProfileAttributes": {"recommendations": [{"catalogItem": item}]}}


def _stored_link(qc, kb_id, template_id):
    tpl = qc.get_message_template(knowledgeBaseId=kb_id, messageTemplateId=template_id)
    recs = tpl["messageTemplate"]["defaultAttributes"]["customerProfileAttributes"]["recommendations"]
    return [r["catalogItem"].get("link") for r in recs]


def _listed_once_settled(qc, kb_id, expected, ctx) -> set:
    """Template names the knowledge base lists, polled until ``expected`` all appear."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        names = set()
        for page in qc.get_paginator("list_message_templates").paginate(knowledgeBaseId=kb_id):
            names.update(t["name"] for t in page["messageTemplateSummaries"])
        if expected <= names or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A recommendation catalog item link in a template's default attributes is stored at 32767
    characters and refused at 32768 with a ValidationException naming the member path.
    """
    qc = ctx.client("qconnect")
    unchecked = ctx.client("qconnect", config=Config(parameter_validation=False))

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-qlink-"),
        knowledgeBaseType="MESSAGE_TEMPLATES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    status = _wait_active(qc, kb_id, ctx)
    assert status == "ACTIVE", f"knowledge base status is {status!r}, expected 'ACTIVE'"

    def remember(made):
        tid = made["messageTemplate"]["messageTemplateId"]
        ctx.on_cleanup(_teardown(
            lambda: qc.delete_message_template(knowledgeBaseId=kb_id, messageTemplateId=tid),
            "ResourceNotFoundException"))

    over_name = ctx.unique_name("sim2real-behav-qlink-over-")
    got = _refused(lambda: qc.create_message_template(
        knowledgeBaseId=kb_id, name=over_name, channelSubtype="EMAIL", content=_BODY,
        defaultAttributes=_defaults("L" * (LINK_LIMIT + 1)),
    ), remember)
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'defaultAttributes.customerProfileAttributes.recommendations.1.member.catalogItem.link'"
        f" failed to satisfy constraint: Member must have length less than or equal to {LINK_LIMIT}",
    ), f"a {LINK_LIMIT + 1}-character link answered {got!r}"

    at_limit = "L" * LINK_LIMIT
    max_name = ctx.unique_name("sim2real-behav-qlink-max-")
    made = qc.create_message_template(
        knowledgeBaseId=kb_id, name=max_name,
        channelSubtype="EMAIL", content=_BODY, defaultAttributes=_defaults(at_limit),
    )
    remember(made)
    max_id = made["messageTemplate"]["messageTemplateId"]
    stored = _stored_link(qc, kb_id, max_id)
    assert stored == [at_limit], (
        f"the {LINK_LIMIT}-character link read back as lengths "
        f"{[len(s) if isinstance(s, str) else s for s in stored]!r}"
    )

    empty_name = ctx.unique_name("sim2real-behav-qlink-empty-")
    made = unchecked.create_message_template(
        knowledgeBaseId=kb_id, name=empty_name,
        channelSubtype="EMAIL", content=_BODY, defaultAttributes=_defaults(""),
    )
    remember(made)
    empty_id = made["messageTemplate"]["messageTemplateId"]
    stored = _stored_link(qc, kb_id, empty_id)
    assert stored == [""], f"an empty link read back as {stored!r}"

    names = _listed_once_settled(qc, kb_id, {max_name, empty_name}, ctx)
    assert names == {max_name, empty_name}, (
        f"the knowledge base lists {sorted(names)!r}; the refused one was {over_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
