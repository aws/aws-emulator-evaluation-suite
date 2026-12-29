"""render-message-template-shipping-address3-over-32767-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "render-message-template-shipping-address3-over-32767-characters-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]

_ATTRIBUTE_MAX = 32767
_VARIABLE = "{{Attributes.Customer.ShippingAddress3}}"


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


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises when the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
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


def _address_line(length):
    """A street line repeated out to exactly ``length`` characters."""
    unit = "1 Example Street "
    return (unit * (length // len(unit) + 1))[:length]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RenderMessageTemplate fills a 32767-character shippingAddress3 into the body in full, and
    refuses one of 32768 characters with ValidationException.
    """
    qc = ctx.client("qconnect")
    kb_id = _uuid(qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"),
        knowledgeBaseType="MESSAGE_TEMPLATES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"], "knowledge base")
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    status = _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        120,
    )
    assert status == "ACTIVE", f"the knowledge base settled in {status!r}, expected ACTIVE"

    body = f"Your parcel goes to {_VARIABLE} today."
    template_id = _uuid(qc.create_message_template(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-qc-tmpl-"),
        channelSubtype="SMS",
        content={"sms": {"body": {"plainText": {"content": body}}}},
        tags={"sim2real": CHECK},
    )["messageTemplate"]["messageTemplateId"], "message template")
    ctx.on_cleanup(
        _gone_ok(
            lambda: qc.delete_message_template(knowledgeBaseId=kb_id, messageTemplateId=template_id),
            "ResourceNotFoundException",
        )
    )

    line = _address_line(_ATTRIBUTE_MAX)
    rendered = qc.render_message_template(
        knowledgeBaseId=kb_id,
        messageTemplateId=template_id,
        attributes={"customerProfileAttributes": {"shippingAddress3": line}},
    )
    text = rendered["content"]["sms"]["body"]["plainText"]["content"]
    expected = f"Your parcel goes to {line} today."
    assert text == expected, (
        f"the rendered body is {len(text)} characters ending {text[-60:]!r}; "
        f"expected {len(expected)} characters with the address filled in"
    )
    unfilled = rendered.get("attributesNotInterpolated", [])
    assert unfilled == [], f"variables reported as not interpolated: {unfilled!r}"

    got = _refusal(
        lambda: qc.render_message_template(
            knowledgeBaseId=kb_id,
            messageTemplateId=template_id,
            attributes={"customerProfileAttributes": {"shippingAddress3": _address_line(_ATTRIBUTE_MAX + 1)}},
        )
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'attributes.customerProfileAttributes.shippingAddress3' "
        "failed to satisfy constraint: Member must have length less than or equal to 32767",
    ), f"a 32768-character shippingAddress3 gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
