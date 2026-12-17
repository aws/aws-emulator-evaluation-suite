"""curation-policy-published-versions-stay-frozen."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "curation-policy-published-versions-stay-frozen"
GROUP = "curation-policies"
SERVICES = ["context"]

_ID = re.compile(r"^pol-[a-z0-9]+(-[a-z0-9]+)*$")
_REV = re.compile(r"[\x21-\x7E]{1,64}")

_HOLD_TRACE = (
    "forbid (\n  principal,\n  action == AWS::Context::Action::\"PublishChangeSet\",\n"
    "  resource is AWS::Context::ChangeSet\n)\nwhen { resource has generatedBy && "
    "resource.generatedBy == AWS::Context::Activity::\"TRACE_ANALYSIS\" };"
)
_HOLD_ALL = (
    "forbid (\n  principal,\n  action == AWS::Context::Action::\"PublishChangeSet\",\n"
    "  resource is AWS::Context::ChangeSet\n);"
)


def _undo_policy(ctx_client, policy_id):
    """Delete the policy; a policy already deleted answers success, a missing one not-found."""

    def undo() -> None:
        try:
            ctx_client.delete_curation_policy(curationPolicyId=policy_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _rev(step, body):
    """The revisionId ``body`` carries, asserted to be 1-64 printable ASCII characters."""
    rev = body.get("revisionId")
    assert isinstance(rev, str) and _REV.fullmatch(rev), f"{step} revisionId {rev!r} is not a revision"
    return rev


def _listed(ctx_client, policy_id):
    """The summary ListCurationPolicies returns for ``policy_id``, or None when it is not listed."""
    found = None
    for page in ctx_client.get_paginator("list_curation_policies").paginate():
        for item in page["items"]:
            if item["id"] == policy_id:
                found = item
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Editing a published policy's working copy changes neither its published version nor its
    status; each publish freezes the document it published, createdAt never moves, and a deleted
    policy leaves the listing while GetCurationPolicy still reads it as DELETED.
    """
    cx = ctx.client("context")
    name = ctx.unique_name("sim2real-behav-ctx-cp-")

    made = cx.create_curation_policy(
        clientToken=str(uuid.uuid4()), name=name, policyDocument=_HOLD_TRACE,
        description="holds trace-analysis change sets",
    )
    policy_id = made["id"]
    ctx.on_cleanup(_undo_policy(cx, policy_id))
    assert _ID.match(policy_id), f"CreateCurationPolicy id {policy_id!r} is not a policy id"
    want_arn = (
        rf"arn:[^:]+:context:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":curation-policy/{re.escape(policy_id)}"
    )
    assert re.fullmatch(want_arn, made["arn"]), f"arn {made['arn']!r} does not name {policy_id!r}"
    rev_made = _rev("CreateCurationPolicy", made)
    created_at = made["createdAt"]
    assert made["updatedAt"] == created_at, (
        f"a new policy has updatedAt {made['updatedAt']!r}, not its createdAt {created_at!r}"
    )
    assert made["status"] == "DRAFT" and "lastPublishedVersion" not in made, (
        f"a new policy reads status {made['status']!r}, version {made.get('lastPublishedVersion')!r}"
    )

    v1 = cx.create_curation_policy_version(
        clientToken=str(uuid.uuid4()), curationPolicyId=policy_id, revisionId=rev_made
    )
    rev_v1 = _rev("CreateCurationPolicyVersion", v1)
    assert (v1["status"], v1.get("lastPublishedVersion")) == ("ACTIVE", "1"), (
        f"first publish gave status {v1['status']!r}, version {v1.get('lastPublishedVersion')!r}"
    )

    edited = cx.update_curation_policy(
        clientToken=str(uuid.uuid4()), curationPolicyId=policy_id, revisionId=rev_v1,
        policyDocument=_HOLD_ALL,
    )
    rev_edited = _rev("UpdateCurationPolicy", edited)
    assert rev_edited != rev_v1, "an update kept the revisionId it was sent"
    assert (edited["status"], edited.get("lastPublishedVersion")) == ("ACTIVE", "1"), (
        f"editing the working copy gave status {edited['status']!r}, "
        f"version {edited.get('lastPublishedVersion')!r}; only a publish may change them"
    )
    assert edited["createdAt"] == created_at, f"createdAt moved to {edited['createdAt']!r}"
    assert edited["updatedAt"] > created_at, (
        f"updatedAt {edited['updatedAt']!r} did not move past createdAt {created_at!r} on update"
    )

    frozen = cx.get_curation_policy(curationPolicyId=policy_id, version="1")
    assert frozen["policyDocument"] == _HOLD_TRACE, (
        f"version 1 changed with the working copy: {frozen['policyDocument']!r}"
    )
    draft = cx.get_curation_policy(curationPolicyId=policy_id, version="DRAFT")
    assert draft["policyDocument"] == _HOLD_ALL, f"working copy reads {draft['policyDocument']!r}"
    assert draft["revisionId"] == rev_edited, "the DRAFT read is not the edited revision"

    v2 = cx.create_curation_policy_version(
        clientToken=str(uuid.uuid4()), curationPolicyId=policy_id, revisionId=rev_edited
    )
    assert v2.get("lastPublishedVersion") == "2", f"second publish gave {v2.get('lastPublishedVersion')!r}"
    pinned = {
        version: cx.get_curation_policy(curationPolicyId=policy_id, version=version)["policyDocument"]
        for version in ("1", "2")
    }
    assert pinned == {"1": _HOLD_TRACE, "2": _HOLD_ALL}, f"published documents read {pinned!r}"

    live = _listed(cx, policy_id)
    assert live is not None, f"ListCurationPolicies does not list live policy {policy_id!r}"
    assert (live["name"], live.get("lastPublishedVersion")) == (name, "2"), (
        f"the listing summary reads name {live['name']!r}, version {live.get('lastPublishedVersion')!r}"
    )

    cx.delete_curation_policy(curationPolicyId=policy_id)
    gone = cx.get_curation_policy(curationPolicyId=policy_id)
    assert (gone["status"], gone.get("lastPublishedVersion")) == ("DELETED", "2"), (
        f"a deleted policy reads status {gone['status']!r}, version {gone.get('lastPublishedVersion')!r}"
    )
    assert _listed(cx, policy_id) is None, f"ListCurationPolicies still lists deleted {policy_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
