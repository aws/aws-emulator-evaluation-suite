"""batch-create-related-item-comment-lands-on-each-case."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-related-item-comment-lands-on-each-case"
GROUP = "data-plane"
SERVICES = ["connectcases"]

# Domain, template, field, case and related item ids all come back as lowercase UUIDs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what):
    """Return ``value`` after asserting it has the UUID form of a Cases id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} is not a UUID: {type(value).__name__} of length {len(value) if isinstance(value, str) else 0}"
    )
    return value


# Shaped like a case id, and never created by this check.
_UNKNOWN_CASE = "a3b4c5d6-e7f8-4a9b-8c0d-1e2f3a4b5c6d"


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, ok, what, budget_s=90.0):
    """Re-read until ``ok`` holds; on timeout raise with the last value read."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s}s; last value {value!r}")
        time.sleep(2.0)


def _retire_domain(cc, domain_id):
    cc.delete_domain(domainId=domain_id)

    def missing():
        try:
            cc.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(missing, bool, "domain deletion")


def _comments(cc, domain_id, case_id):
    """``{relatedItemId: body}`` for every comment on the case."""
    out, token = {}, None
    while True:
        kwargs = {"domainId": domain_id, "caseId": case_id, "filters": [{"comment": {}}]}
        if token:
            kwargs["nextToken"] = token
        page = cc.search_related_items(**kwargs)
        for item in page["relatedItems"]:
            out[item["relatedItemId"]] = item["content"]["comment"]["body"]
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchCreateRelatedItem attaches one comment to every listed case, each under its own related
    item id that a per-case search returns with the body, and reports an unknown case with CASE_NOT_FOUND.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_connect-cases_BatchCreateRelatedItem.html
    """
    cc = ctx.client("connectcases")
    domain_id = cc.create_domain(name=ctx.unique_name("sim2real-behav-ccbc-"))["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: _retire_domain(cc, d), "ResourceNotFoundException"))
    _uuid(domain_id, "CreateDomain domainId")
    status = _poll(
        lambda: cc.get_domain(domainId=domain_id)["domainStatus"],
        lambda s: s != "CreationInProgress",
        "domain activation",
    )
    assert status == "Active", f"domain settled at {status!r}, expected 'Active'"

    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-behav-ccbc-tpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(_teardown(
        lambda t=template_id: cc.delete_template(domainId=domain_id, templateId=t),
        "ResourceNotFoundException",
    ))
    _uuid(template_id, "CreateTemplate templateId")
    case_ids = []
    for _ in range(2):
        case_id = cc.create_case(
            domainId=domain_id,
            templateId=template_id,
            fields=[{"id": "title", "value": {"stringValue": ctx.unique_name("sim2real-behav-ccbc-")}}],
        )["caseId"]
        ctx.on_cleanup(_teardown(
            lambda c=case_id: cc.delete_case(domainId=domain_id, caseId=c), "ResourceNotFoundException"
        ))
        _uuid(case_id, "CreateCase caseId")
        case_ids.append(case_id)

    assert case_ids[0] != case_ids[1], "the two CreateCase calls returned the same case id"
    body = ctx.unique_name("shared note ")
    resp = cc.batch_create_related_item(
        domainId=domain_id,
        content={"comment": {"body": body, "contentType": "Text/Plain"}},
        cases=[{"caseIdentifier": {"caseId": c}} for c in [*case_ids, _UNKNOWN_CASE]],
    )
    created = {
        e["caseIdentifier"].get("caseId"): _uuid(e["relatedItemId"], "successfulItems relatedItemId")
        for e in resp["successfulItems"]
    }
    assert set(created) == set(case_ids), (
        f"successfulItems covered {len(created)} case(s), {len(set(created) & set(case_ids))} of the 2 created"
    )
    assert len(set(created.values())) == 2, "both cases were given the same related item id"
    failed = [(e["caseIdentifier"].get("caseId"), e["errorCode"]) for e in resp["failedItems"]]
    assert failed == [(_UNKNOWN_CASE, "CASE_NOT_FOUND")], (
        f"failedItems was {failed!r}, expected only the unknown id with CASE_NOT_FOUND"
    )

    for case_id in case_ids:
        seen = _poll(
            lambda c=case_id: _comments(cc, domain_id, c),
            lambda m, c=case_id: created[c] in m,
            "the batch comment in a case's related items",
        )
        assert seen == {created[case_id]: body}, (
            f"a case's comments were {sorted(seen.values())!r}, expected exactly the one batch body"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
