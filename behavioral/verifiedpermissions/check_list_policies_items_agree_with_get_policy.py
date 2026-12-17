"""list-policies-items-agree-with-get-policy."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policies-items-agree-with-get-policy"
GROUP = "control-plane"
SERVICES = ["verifiedpermissions"]

_SAME = (
    "policyStoreId", "policyId", "policyType", "principal", "resource", "effect", "name",
    "createdDate", "lastUpdatedDate",
)
_STATIC = (
    'permit(principal == Reader::"ana", action in [Action::"open", Action::"print"], '
    'resource == Ledger::"q3");'
)
_TEMPLATE = 'forbid(principal == ?principal, action == Action::"shred", resource == ?resource);'


def _quietly_gone(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found code counts as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _listed(avp, store_id: str) -> dict:
    items, token = {}, None
    for _ in range(20):
        kwargs = {"policyStoreId": store_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = avp.list_policies(**kwargs)
        for item in page["policies"]:
            items[item["policyId"]] = item
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError(f"ListPolicies still paging after 20 pages; saw {sorted(items)!r}")


def _poll_listed(avp, store_id: str, wanted: set, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        items = _listed(avp, store_id)
        if wanted <= set(items):
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"ListPolicies never listed {sorted(wanted)!r}; saw {sorted(items)!r}")
        time.sleep(1.0)


def _read(avp, store_id: str, policy_id: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return avp.get_policy(policyStoreId=store_id, policyId=policy_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


def _actions(record: dict) -> list:
    return sorted((a["actionType"], a["actionId"]) for a in record.get("actions", []))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListPolicies item states the same type, scope, actions, effect, name and dates as
    GetPolicy for a static and a template-linked policy, and each matches the Cedar it came from.
    """
    avp = ctx.client("verifiedpermissions")
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("pol-list-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(lambda sid=store_id: _quietly_gone(
        lambda: avp.delete_policy_store(policyStoreId=sid), "ResourceNotFoundException"))

    template_id = avp.create_policy_template(
        policyStoreId=store_id, description="policy description", statement=_TEMPLATE
    )["policyTemplateId"]
    ctx.on_cleanup(lambda tid=template_id: _quietly_gone(
        lambda: avp.delete_policy_template(policyStoreId=store_id, policyTemplateId=tid),
        "ResourceNotFoundException"))

    static_name = f"name/{ctx.unique_name('static-')}"
    static_id = avp.create_policy(
        policyStoreId=store_id,
        name=static_name,
        definition={"static": {"description": "ana opens and prints q3", "statement": _STATIC}},
    )["policyId"]
    ctx.on_cleanup(lambda pid=static_id: _quietly_gone(
        lambda: avp.delete_policy(policyStoreId=store_id, policyId=pid), "ResourceNotFoundException"))

    principal = {"entityType": "Reader", "entityId": "bo"}
    resource = {"entityType": "Ledger", "entityId": "q4"}
    linked_name = f"name/{ctx.unique_name('linked-')}"
    linked_id = avp.create_policy(
        policyStoreId=store_id,
        name=linked_name,
        definition={"templateLinked": {
            "policyTemplateId": template_id, "principal": principal, "resource": resource}},
    )["policyId"]
    ctx.on_cleanup(lambda pid=linked_id: _quietly_gone(
        lambda: avp.delete_policy(policyStoreId=store_id, policyId=pid), "ResourceNotFoundException"))
    for pid in (template_id, static_id, linked_id):
        assert re.fullmatch(r"[a-zA-Z0-9-/_]+", pid), f"an id has an unexpected form: {pid!r}"

    items = _poll_listed(avp, store_id, {static_id, linked_id})
    assert set(items) == {static_id, linked_id}, f"the store lists {sorted(items)!r}"

    for pid in (static_id, linked_id):
        item, detail = items[pid], _read(avp, store_id, pid)
        assert detail.get("policyStoreId") == store_id, f"{pid}: GetPolicy policyStoreId {detail.get('policyStoreId')!r}"
        assert detail.get("policyId") == pid, f"GetPolicy answered for policyId {detail.get('policyId')!r}"
        for key in ("createdDate", "lastUpdatedDate"):
            assert key in detail, f"{pid}: GetPolicy carries no {key}; keys {sorted(detail)!r}"
        assert detail["lastUpdatedDate"] >= detail["createdDate"], (
            f"{pid}: lastUpdatedDate {detail['lastUpdatedDate']!r} precedes createdDate {detail['createdDate']!r}"
        )
        for key in _SAME:
            assert item.get(key) == detail.get(key), (
                f"{pid}: ListPolicies {key}={item.get(key)!r}, GetPolicy {key}={detail.get(key)!r}"
            )
        assert _actions(item) == _actions(detail), (
            f"{pid}: ListPolicies actions {_actions(item)!r}, GetPolicy actions {_actions(detail)!r}"
        )

        if pid == static_id:
            assert detail["policyType"] == "STATIC", f"static policy reports type {detail['policyType']!r}"
            assert detail["name"] == static_name, f"static policy name {detail.get('name')!r}"
            assert detail["effect"] == "Permit", f"static policy effect {detail.get('effect')!r}"
            assert detail["principal"] == {"entityType": "Reader", "entityId": "ana"}, (
                f"static policy principal {detail.get('principal')!r}"
            )
            assert detail["resource"] == {"entityType": "Ledger", "entityId": "q3"}, (
                f"static policy resource {detail.get('resource')!r}"
            )
            assert _actions(detail) == [("Action", "open"), ("Action", "print")], (
                f"static policy actions {_actions(detail)!r}"
            )
            assert item["definition"]["static"].get("description") == detail["definition"]["static"].get(
                "description") == "ana opens and prints q3", (
                f"static descriptions differ: list {item['definition']!r}, get {detail['definition']!r}"
            )
            assert detail["definition"]["static"]["statement"] == _STATIC, (
                f"GetPolicy statement {detail['definition']['static']['statement']!r}"
            )
        else:
            assert detail["policyType"] == "TEMPLATE_LINKED", f"linked policy reports {detail['policyType']!r}"
            assert detail["name"] == linked_name, f"linked policy name {detail.get('name')!r}"
            assert detail["effect"] == "Forbid", f"linked policy effect {detail.get('effect')!r}"
            assert detail["principal"] == principal, f"linked policy principal {detail.get('principal')!r}"
            assert detail["resource"] == resource, f"linked policy resource {detail.get('resource')!r}"
            assert _actions(detail) == [("Action", "shred")], f"linked policy actions {_actions(detail)!r}"
            want = {"policyTemplateId": template_id, "principal": principal, "resource": resource}
            assert item["definition"]["templateLinked"] == detail["definition"]["templateLinked"] == want, (
                f"linked definitions: list {item['definition']!r}, get {detail['definition']!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
