"""create-policy-template-id-over-200-bytes-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-template-id-over-200-bytes-rejected"
GROUP = "limits"
SERVICES = ["verifiedpermissions"]

# Model pattern and length of policy store, policy and template identifiers.
_ID = re.compile(r"[a-zA-Z0-9/_-]{1,200}")

_PRINCIPAL = {"entityType": "Vault::Member", "entityId": "m-1"}
_RESOURCE = {"entityType": "Vault::Locker", "entityId": "l-1"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _link(avp, store: str, template_id: str) -> dict:
    return avp.create_policy(
        policyStoreId=store,
        definition={"templateLinked": {
            "policyTemplateId": template_id, "principal": _PRINCIPAL, "resource": _RESOURCE,
        }},
    )


def _policy_ids(avp, store: str) -> set[str]:
    pages = avp.get_paginator("list_policies").paginate(policyStoreId=store)
    return {p["policyId"] for page in pages for p in page["policies"]}


def _listed_with(avp, store: str, policy_id: str, budget_s: float = 60.0) -> set[str]:
    """Polls ListPolicies until ``policy_id`` is listed and returns every listed ID."""
    deadline = time.monotonic() + budget_s
    while True:
        held = _policy_ids(avp, store)
        if policy_id in held:
            return held
        if time.monotonic() > deadline:
            raise AssertionError(f"ListPolicies did not list the linked policy within {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A template-linked CreatePolicy naming an unknown template ID of 65 or 200 bytes is refused
    as ResourceNotFoundException, and one of 201 bytes fails length validation first.
    """
    avp = ctx.client("verifiedpermissions")
    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-behav-tplid-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    assert _ID.fullmatch(store), f"policyStoreId of length {len(store)} is off the model pattern"
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store))

    template = avp.create_policy_template(
        policyStoreId=store,
        statement='permit(principal == ?principal, action, resource in ?resource);',
    )["policyTemplateId"]
    assert _ID.fullmatch(template), (
        f"policyTemplateId of length {len(template)} is off the model pattern"
    )
    assert template != store, "CreatePolicyTemplate returned the policy store's own ID"
    linked = _link(avp, store, template)
    linked_id = linked["policyId"]
    assert _ID.fullmatch(linked_id), f"policyId of length {len(linked_id)} is off the model pattern"
    assert linked_id not in (store, template), (
        "the linked policy's ID repeats the store or template ID"
    )
    assert linked["policyStoreId"] == store, "the linked policy names another policy store"
    assert linked["policyType"] == "TEMPLATE_LINKED", f"linking gave {linked['policyType']!r}"
    assert linked["principal"] == _PRINCIPAL and linked["resource"] == _RESOURCE, (
        f"the linked policy carries {linked.get('principal')!r} and {linked.get('resource')!r}"
    )

    for size in (65, 200):
        got = _refusal(lambda n=size: _link(avp, store, "t" * n))
        assert got == ("ResourceNotFoundException", "Resource not found"), (
            f"an unknown {size}-byte template ID gave {got!r}"
        )

    over = 201
    got = _refusal(lambda: _link(avp, store, "t" * over))
    want = (
        "ValidationException",
        f"1 validation error detected. Value with length {over} at "
        "'/definition/templateLinked/policyTemplateId' failed to satisfy constraint: "
        "Member must have length between 1 and 200, inclusive",
    )
    assert got == want, f"a {over}-byte template ID gave {got!r}, expected {want!r}"

    held = _listed_with(avp, store, linked_id)
    assert held == {linked_id}, (
        f"the store holds {len(held)} policies after three refused links, expected only the one linked"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
