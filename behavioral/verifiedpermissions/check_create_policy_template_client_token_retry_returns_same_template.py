"""create-policy-template-client-token-retry-returns-same-template."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-template-client-token-retry-returns-same-template"
GROUP = "idempotency"
SERVICES = ["verifiedpermissions"]

_STATEMENT = 'permit(principal == ?principal, action == Shop::Action::"refund", resource == ?resource);'


def _drop(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _template_ids(avp, store_id: str) -> list[str]:
    ids = []
    for page in avp.get_paginator("list_policy_templates").paginate(policyStoreId=store_id):
        ids.extend(t["policyTemplateId"] for t in page["policyTemplates"])
    return ids


def _settled_ids(avp, store_id: str, want: set[str]) -> list[str]:
    """The store's template ids, polled until they hold ``want`` (templates list eventually)."""
    deadline = time.monotonic() + 60
    while True:
        ids = _template_ids(avp, store_id)
        if want <= set(ids) or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyTemplate repeated with its clientToken and identical input returns the first template
    and stores no second one; a fresh token makes a new template, a changed input on the token is a
    ConflictException.
    """
    avp = ctx.client("verifiedpermissions")
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description="sim2real template token store",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store(policyStoreId=store_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", store_id), f"policyStoreId has shape {store_id!r}"

    token = str(uuid.uuid4())
    request = {
        "policyStoreId": store_id,
        "clientToken": token,
        "description": "refund approvers",
        "statement": _STATEMENT,
    }
    first = avp.create_policy_template(**request)
    tid = first["policyTemplateId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_template(policyStoreId=store_id, policyTemplateId=tid),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", tid), f"policyTemplateId has shape {tid!r}"

    again = avp.create_policy_template(**request)
    if again["policyTemplateId"] != tid:
        ctx.on_cleanup(_drop(
            lambda t=again["policyTemplateId"]: avp.delete_policy_template(policyStoreId=store_id,
                                                                           policyTemplateId=t),
            "ResourceNotFoundException",
        ))
    replay = (again["policyStoreId"], again["policyTemplateId"], again["createdDate"])
    assert replay == (store_id, tid, first["createdDate"]), (
        f"the retry with the same clientToken answered store/template/createdDate {replay!r}, "
        f"expected the first call's {(store_id, tid, first['createdDate'])!r}"
    )

    stored = avp.get_policy_template(policyStoreId=store_id, policyTemplateId=tid)
    assert (stored["statement"], stored.get("description")) == (_STATEMENT, "refund approvers"), (
        f"GetPolicyTemplate returned {(stored['statement'], stored.get('description'))!r}"
    )

    got = _refusal(lambda: avp.create_policy_template(**{**request, "description": "refund reviewers"}))
    assert got == ("ConflictException", "Resource was already created using this clientToken but with a different request payload"), (
        f"reusing the clientToken with a changed description answered {got!r}"
    )

    other = avp.create_policy_template(**{**request, "clientToken": str(uuid.uuid4())})
    tid2 = other["policyTemplateId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_template(policyStoreId=store_id, policyTemplateId=tid2),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", tid2), f"policyTemplateId has shape {tid2!r}"
    assert tid2 != tid, f"a new clientToken with the same input returned the existing template {tid2!r}"

    # The fresh-token template is written after both retries, so once it lists, anything either
    # retry stored lists too; the exact set then shows they stored nothing.
    held = _settled_ids(avp, store_id, {tid, tid2})
    assert sorted(held) == sorted([tid, tid2]), (
        f"the store holds templates {sorted(held)!r}, expected exactly {sorted([tid, tid2])!r}"
    )
    kept = avp.get_policy_template(policyStoreId=store_id, policyTemplateId=tid).get("description")
    assert kept == "refund approvers", f"the refused retry changed the template's description to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
