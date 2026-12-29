"""render-catalog-item-id-over-32767-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "render-catalog-item-id-over-32767-chars-rejected"
GROUP = "message-templates"
SERVICES = ["qconnect"]

ID_LIMIT = 32767
_GREETING = "Hello {{Attributes.Customer.FirstName}}, your picks are ready"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _render_refusal(fn):
    """``(code, message)`` the render is refused with; a render that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the render succeeded: {out.get('content')!r}")


def _attributes(item_id: str) -> dict:
    return {"customerProfileAttributes": {
        "firstName": "Jane",
        "recommendations": [{"catalogItem": {"id": item_id, "name": "Rain jacket"}}],
    }}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """RenderMessageTemplate interpolates a template when a recommendation catalog item id is
    32767 characters and refuses 32768 with a ValidationException naming the member path.
    """
    qc = ctx.client("qconnect")
    unchecked = ctx.client("qconnect", config=Config(parameter_validation=False))

    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-behav-qrid-"),
        knowledgeBaseType="MESSAGE_TEMPLATES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    while status != "ACTIVE" and time.monotonic() < deadline:
        time.sleep(2)
        status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    assert status == "ACTIVE", f"knowledge base status is {status!r}, expected 'ACTIVE'"

    template_id = qc.create_message_template(
        knowledgeBaseId=kb_id, name=ctx.unique_name("sim2real-behav-qrid-tpl-"),
        channelSubtype="SMS", content={"sms": {"body": {"plainText": {"content": _GREETING}}}},
    )["messageTemplate"]["messageTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: qc.delete_message_template(knowledgeBaseId=kb_id, messageTemplateId=template_id),
        "ResourceNotFoundException"))

    rendered_text = "Hello Jane, your picks are ready"
    for item_id in ("I" * ID_LIMIT, ""):
        out = unchecked.render_message_template(
            knowledgeBaseId=kb_id, messageTemplateId=template_id, attributes=_attributes(item_id))
        body = out["content"]["sms"]["body"]["plainText"]["content"]
        assert body == rendered_text, f"a {len(item_id)}-character id rendered {body!r}"
        assert out["attributesNotInterpolated"] == [], (
            f"a {len(item_id)}-character id left {out['attributesNotInterpolated']!r} unfilled"
        )

    got = _render_refusal(lambda: qc.render_message_template(
        knowledgeBaseId=kb_id, messageTemplateId=template_id,
        attributes=_attributes("I" * (ID_LIMIT + 1))))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'attributes.customerProfileAttributes.recommendations.1.member.catalogItem.id'"
        f" failed to satisfy constraint: Member must have length less than or equal to {ID_LIMIT}",
    ), f"a {ID_LIMIT + 1}-character id answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
