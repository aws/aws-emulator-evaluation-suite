"""curation-policy-listing-follows-status-and-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "curation-policy-listing-follows-status-and-delete"
GROUP = "curation-policies"
SERVICES = ["context"]

_DOC = ('forbid (principal, action == AWS::Context::Action::"PublishChangeSet", '
        'resource is AWS::Context::ChangeSet);')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(cx, ids: set, **filters) -> dict:
    """The summaries of ``ids`` across every ListCurationPolicies page, two items a page."""
    found = {}
    for page in cx.get_paginator("list_curation_policies").paginate(
            PaginationConfig={"PageSize": 2}, **filters):
        for item in page["items"]:
            if item["id"] in ids:
                found[item["id"]] = item
    return found


def _poll(ctx, read, done, what: str):
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCurationPolicies filters by status (a draft under DRAFT, a published policy under
    ACTIVE, both unfiltered) and stops listing a deleted policy, which GetCurationPolicy still
    returns as DELETED and UpdateCurationPolicy refuses as a conflict.
    """
    cx = ctx.client("context")
    made = {}
    for role in ("draft", "published"):
        name = ctx.unique_name(f"sim2real-behav-ctx-{role}-")[:63]
        out = cx.create_curation_policy(name=name, policyDocument=_DOC,
                                        tags={"sim2real": CHECK})
        pid = out["id"]
        ctx.on_cleanup(_teardown(lambda p=pid: cx.delete_curation_policy(curationPolicyId=p),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(r"pol-[0-9a-f]{32}", pid), f"policy id {pid!r} is not pol-<32 hex>"
        made[role] = (pid, name, out["revisionId"])
    draft_id, draft_name, draft_rev = made["draft"]
    pub_id, pub_name, pub_rev = made["published"]
    ours = {draft_id, pub_id}

    published = cx.create_curation_policy_version(curationPolicyId=pub_id, revisionId=pub_rev)
    assert published["status"] == "ACTIVE", f"publishing left status {published['status']!r}"

    drafts = _poll(ctx, lambda: _listed(cx, ours, status="DRAFT"),
                   lambda f: set(f) == {draft_id}, "DRAFT listing never held only the draft")
    assert drafts[draft_id]["name"] == draft_name, f"draft summary {drafts[draft_id]!r}"
    assert drafts[draft_id]["status"] == "DRAFT", f"draft summary {drafts[draft_id]!r}"
    assert "lastPublishedVersion" not in drafts[draft_id], f"draft summary {drafts[draft_id]!r}"
    assert "policyDocument" not in drafts[draft_id], "a summary carried the policy document"

    active = _poll(ctx, lambda: _listed(cx, ours, status="ACTIVE"),
                   lambda f: set(f) == {pub_id}, "ACTIVE listing never held only the published")
    assert active[pub_id]["name"] == pub_name, f"published summary {active[pub_id]!r}"
    assert active[pub_id]["lastPublishedVersion"] == "1", f"published summary {active[pub_id]!r}"

    _poll(ctx, lambda: _listed(cx, ours), lambda f: set(f) == ours,
          "an unfiltered listing never held both policies")

    cx.delete_curation_policy(curationPolicyId=draft_id)
    after = _poll(ctx, lambda: _listed(cx, ours), lambda f: set(f) == {pub_id},
                  "the deleted policy kept listing")
    assert after[pub_id]["status"] == "ACTIVE", f"the survivor listed as {after[pub_id]!r}"
    gone = cx.get_curation_policy(curationPolicyId=draft_id)
    assert (gone["id"], gone["status"]) == (draft_id, "DELETED"), (
        f"GetCurationPolicy on the deleted policy returned {(gone['id'], gone['status'])!r}")
    try:
        renamed = cx.update_curation_policy(curationPolicyId=draft_id, revisionId=draft_rev,
                                            name=f"{draft_name[:55]}-renamed")
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"an update of the deleted policy was accepted: {renamed!r}")
    assert refusal == ("ConflictException", f"Curation policy {draft_id} is deleted."), (
        f"an update of the deleted policy gave {refusal!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
