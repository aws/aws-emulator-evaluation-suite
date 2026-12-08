"""analysis-template-description-update-reaches-collaboration-view."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analysis-template-description-update-reaches-collaboration-view"
GROUP = "analysis-template-update"
SERVICES = ["cleanrooms"]

# The model's UUID shape for Clean Rooms resource ids.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _delete_collaboration(cr, cid: str) -> None:
    """Delete the collaboration; AWS answers a gone one with this exact refusal."""
    try:
        cr.delete_collaboration(collaborationIdentifier=cid)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == ("AccessDeniedException", f"No such collaboration: {cid}"):
            return
        raise


def _collaboration_summaries(cr, cid: str) -> dict:
    """ListCollaborationAnalysisTemplates over every page, by template id."""
    found = {}
    pages = cr.get_paginator("list_collaboration_analysis_templates").paginate(
        collaborationIdentifier=cid
    )
    for page in pages:
        for summary in page["collaborationAnalysisTemplateSummaries"]:
            found[summary["id"]] = summary
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAnalysisTemplate replaces only the description: the member's own read, the
    collaboration's read and its template listing all show it, with name and SQL unchanged.
    """
    cr = ctx.client("cleanrooms")
    collab_name = ctx.unique_name("sim2real-behav-cr-tdesc-")
    template_name = ctx.unique_name("sim2real_behav_cr_tdesc_").replace("-", "_")
    sql = "SELECT 41 + 1 AS total_value"

    collab_id = cr.create_collaboration(
        name=collab_name,
        description="template description propagation",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="editor",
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

    created = cr.create_analysis_template(
        membershipIdentifier=membership_id,
        name=template_name,
        description="before the edit",
        format="SQL",
        source={"text": sql},
        tags={"sim2real": CHECK},
    )["analysisTemplate"]
    template_id = created["id"]
    ctx.on_cleanup(
        _teardown(
            lambda tid=template_id: cr.delete_analysis_template(
                membershipIdentifier=membership_id, analysisTemplateIdentifier=tid
            ),
            "ResourceNotFoundException",
        )
    )
    assert _UUID.fullmatch(template_id), f"template id is not a UUID ({len(template_id)} chars)"

    cr.update_analysis_template(
        membershipIdentifier=membership_id,
        analysisTemplateIdentifier=template_id,
        description="after the edit",
    )

    own = cr.get_analysis_template(
        membershipIdentifier=membership_id, analysisTemplateIdentifier=template_id
    )["analysisTemplate"]
    assert (own["description"], own["name"], own["source"].get("text"), own["format"]) == (
        "after the edit", template_name, sql, "SQL"
    ), f"GetAnalysisTemplate after the update read {own!r}"
    assert own["arn"] == created["arn"], "the update changed the template ARN"

    shared = cr.get_collaboration_analysis_template(
        collaborationIdentifier=collab_id, analysisTemplateArn=created["arn"]
    )["collaborationAnalysisTemplate"]
    assert (shared["description"], shared["source"].get("text")) == ("after the edit", sql), (
        f"the collaboration's view read description/text {(shared['description'], shared['source'])!r}"
    )

    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    listed = _collaboration_summaries(cr, collab_id)
    while listed.get(template_id, {}).get("description") != "after the edit":
        if time.monotonic() > deadline:
            raise AssertionError(f"the collaboration listing kept showing {listed!r}")
        time.sleep(2)
        listed = _collaboration_summaries(cr, collab_id)
    assert set(listed) == {template_id}, (
        f"the collaboration lists {len(listed)} templates, expected only the one created"
    )
    row = listed[template_id]
    assert (row["name"], row["collaborationId"], row["arn"]) == (
        template_name, collab_id, created["arn"]
    ), f"listing row is {row!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
