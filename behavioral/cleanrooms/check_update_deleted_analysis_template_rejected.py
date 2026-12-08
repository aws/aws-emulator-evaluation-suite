"""update-deleted-analysis-template-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-deleted-analysis-template-rejected"
GROUP = "analysis-template-update"
SERVICES = ["cleanrooms"]

# The model's UUID shape for collaboration, membership and analysis template ids.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# The not-found refusal's wording, with the template and membership ids it names masked.
_NOT_FOUND = "No analysis template found with id <template> for membership <membership>"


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _delete_collaboration(cr, cid: str) -> None:
    """Delete the collaboration; AWS answers a gone one with this exact refusal."""
    try:
        cr.delete_collaboration(collaborationIdentifier=cid)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == ("AccessDeniedException", f"No such collaboration: {cid}"):
            return
        raise


def _listed_ids(cr, cid: str) -> set:
    """Template ids ListCollaborationAnalysisTemplates returns over every page."""
    pages = cr.get_paginator("list_collaboration_analysis_templates").paginate(
        collaborationIdentifier=cid
    )
    return {s["id"] for page in pages for s in page["collaborationAnalysisTemplateSummaries"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted analysis template leaves the collaboration listing and UpdateAnalysisTemplate
    on its id is refused as not found, while a live sibling in the same membership still updates.
    """
    cr = ctx.client("cleanrooms")
    collab_name = ctx.unique_name("sim2real-behav-cr-tdel-")
    base = ctx.unique_name("sim2real_behav_cr_tdel_").replace("-", "_")

    collab_id = cr.create_collaboration(
        name=collab_name,
        description="deleted template update",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="pruner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(lambda cid=collab_id: _delete_collaboration(cr, cid))
    assert _UUID.fullmatch(collab_id), f"collaboration id is not a UUID ({len(collab_id)} chars)"

    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]

    def _drop_membership(cid=collab_id, mid=membership_id) -> None:
        # The creator's membership is refused deletion while its collaboration exists.
        _delete_collaboration(cr, cid)
        _teardown(lambda: cr.delete_membership(membershipIdentifier=mid),
                  "ResourceNotFoundException")()

    ctx.on_cleanup(_drop_membership)
    assert _UUID.fullmatch(membership_id), f"membership id is not a UUID ({len(membership_id)} chars)"

    ids = {}
    for role in ("kept", "gone"):
        tid = cr.create_analysis_template(
            membershipIdentifier=membership_id,
            name=f"{base}_{role}",
            description=f"{role} template",
            format="SQL",
            source={"text": f"SELECT '{role}' AS role_value"},
            tags={"sim2real": CHECK},
        )["analysisTemplate"]["id"]
        ctx.on_cleanup(
            _teardown(
                lambda t=tid: cr.delete_analysis_template(
                    membershipIdentifier=membership_id, analysisTemplateIdentifier=t
                ),
                "ResourceNotFoundException",
            )
        )
        assert _UUID.fullmatch(tid), f"the {role} template id is not a UUID ({len(tid)} chars)"
        ids[role] = tid

    cr.delete_analysis_template(
        membershipIdentifier=membership_id, analysisTemplateIdentifier=ids["gone"]
    )
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    listed = _listed_ids(cr, collab_id)
    while listed != {ids["kept"]}:
        if time.monotonic() > deadline:
            raise AssertionError(f"after one delete the listing holds {len(listed)} templates")
        time.sleep(2)
        listed = _listed_ids(cr, collab_id)

    code, message = _refusal(
        lambda: cr.update_analysis_template(
            membershipIdentifier=membership_id,
            analysisTemplateIdentifier=ids["gone"],
            description="never stored",
        )
    )
    masked = (message or "").replace(ids["gone"], "<template>").replace(membership_id, "<membership>")
    assert (code, masked) == ("ResourceNotFoundException", _NOT_FOUND), (
        f"updating the deleted template gave {code!r} with message, ids masked, {masked!r}"
    )
    assert _listed_ids(cr, collab_id) == {ids["kept"]}, (
        "the refused update brought the deleted template back into the listing"
    )

    cr.update_analysis_template(
        membershipIdentifier=membership_id,
        analysisTemplateIdentifier=ids["kept"],
        description="still editable",
    )
    kept = cr.get_analysis_template(
        membershipIdentifier=membership_id, analysisTemplateIdentifier=ids["kept"]
    )["analysisTemplate"]
    assert kept["description"] == "still editable", (
        f"the live sibling's description reads {kept['description']!r} after its update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
