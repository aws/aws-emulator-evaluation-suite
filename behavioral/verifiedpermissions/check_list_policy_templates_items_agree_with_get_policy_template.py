"""list-policy-templates-items-agree-with-get-policy-template."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policy-templates-items-agree-with-get-policy-template"
GROUP = "control-plane"
SERVICES = ["verifiedpermissions"]

_SHARED = ("policyStoreId", "policyTemplateId", "name", "description", "createdDate", "lastUpdatedDate")
_STATEMENT = 'permit(principal == ?principal, action == Action::"read", resource == ?resource);'


def _drop_store(avp, store_id: str) -> None:
    """Delete a policy store; only its own not-found answer counts as already gone."""
    try:
        avp.delete_policy_store(policyStoreId=store_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_template(avp, store_id: str, template_id: str) -> None:
    try:
        avp.delete_policy_template(policyStoreId=store_id, policyTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _all_items(avp, store_id: str) -> dict:
    """Every template item of the store, read one per page so the token is followed."""
    items, token = {}, None
    for _ in range(20):
        kwargs = {"policyStoreId": store_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = avp.list_policy_templates(**kwargs)
        for item in page["policyTemplates"]:
            items[item["policyTemplateId"]] = item
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError(f"ListPolicyTemplates still paging after 20 pages; saw {sorted(items)!r}")


def _items_until(avp, store_id: str, done, what: str, budget_s: float = 60.0) -> dict:
    """Poll the listing until ``done(items)`` holds; the service is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        items = _all_items(avp, store_id)
        if done(items):
            return items
        if time.monotonic() > deadline:
            raise AssertionError(f"ListPolicyTemplates never showed {what}; last saw {items!r}")
        time.sleep(1.0)


def _get_template(avp, store_id: str, template_id: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return avp.get_policy_template(policyStoreId=store_id, policyTemplateId=template_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


def _agree(item: dict, detail: dict, label: str) -> None:
    for key in _SHARED:
        assert item.get(key) == detail.get(key), (
            f"{label}: ListPolicyTemplates has {key}={item.get(key)!r} but GetPolicyTemplate has "
            f"{detail.get(key)!r}"
        )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListPolicyTemplates item carries the same id, name, description and dates as
    GetPolicyTemplate for that template, across pages and again after an update changes it.
    """
    avp = ctx.client("verifiedpermissions")
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("tmpl-list-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(lambda sid=store_id: _drop_store(avp, sid))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]+", store_id), f"policyStoreId has an unexpected form: {store_id!r}"

    sent = {}
    for label in ("alpha", "beta"):
        name = f"name/{ctx.unique_name(label + '-')}"
        description = f"template {label} for listing"
        template_id = avp.create_policy_template(
            policyStoreId=store_id, name=name, description=description, statement=_STATEMENT
        )["policyTemplateId"]
        ctx.on_cleanup(lambda tid=template_id: _drop_template(avp, store_id, tid))
        assert re.fullmatch(r"[a-zA-Z0-9-/_]+", template_id), (
            f"policyTemplateId has an unexpected form: {template_id!r}"
        )
        sent[template_id] = {"name": name, "description": description}

    items = _items_until(
        avp, store_id, lambda got: set(sent) <= set(got), f"both templates {sorted(sent)!r}"
    )
    assert set(items) == set(sent), f"the store lists templates {sorted(items)!r}, created {sorted(sent)!r}"

    for template_id, values in sent.items():
        detail = _get_template(avp, store_id, template_id)
        _agree(items[template_id], detail, template_id)
        assert detail["name"] == values["name"], f"GetPolicyTemplate name {detail['name']!r}, sent {values['name']!r}"
        assert detail["description"] == values["description"], (
            f"GetPolicyTemplate description {detail.get('description')!r}, sent {values['description']!r}"
        )
        assert detail["statement"] == _STATEMENT, f"GetPolicyTemplate statement {detail['statement']!r}"
        assert detail["policyStoreId"] == store_id, f"template reports store {detail['policyStoreId']!r}"

    changed_id = sorted(sent)[0]
    new_description = "template description after update"
    avp.update_policy_template(
        policyStoreId=store_id, policyTemplateId=changed_id, description=new_description, statement=_STATEMENT
    )
    items = _items_until(
        avp,
        store_id,
        lambda got: changed_id in got and got[changed_id].get("description") == new_description,
        f"the updated description on {changed_id!r}",
    )
    after = _get_template(avp, store_id, changed_id)
    _agree(items[changed_id], after, f"{changed_id} after update")
    assert after["description"] == new_description, f"updated description reads {after.get('description')!r}"
    assert after["lastUpdatedDate"] >= after["createdDate"], (
        f"lastUpdatedDate {after['lastUpdatedDate']!r} precedes createdDate {after['createdDate']!r}"
    )
    untouched = [tid for tid in sent if tid != changed_id][0]
    assert items[untouched]["description"] == sent[untouched]["description"], (
        f"the template not updated now lists description {items[untouched].get('description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
