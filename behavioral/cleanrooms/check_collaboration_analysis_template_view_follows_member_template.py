"""collaboration-analysis-template-view-follows-member-template."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "collaboration-analysis-template-view-follows-member-template"
GROUP = "analysis-templates"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found answers count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] in codes:
                return
            # A deleted collaboration answers AccessDeniedException "No such collaboration: <id>".
            if err["Code"] == "AccessDeniedException" and err.get("Message", "").startswith("No such collaboration"):
                return
            raise

    return run_it


def _retire_membership(ctx, cr, collab_id, membership_id):
    """Delete the collaboration, then the creator's membership once it reads COLLABORATION_DELETED."""

    def run_it() -> None:
        _gone_ok(lambda: cr.delete_collaboration(collaborationIdentifier=collab_id),
                 "ResourceNotFoundException")()
        deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 10))
        while True:
            try:
                status = cr.get_membership(membershipIdentifier=membership_id)["membership"]["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status in ("COLLABORATION_DELETED", "REMOVED"):
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"membership still reads {status!r} after its collaboration was deleted")
            time.sleep(2)
        _gone_ok(lambda: cr.delete_membership(membershipIdentifier=membership_id),
                 "ResourceNotFoundException")()

    return run_it


def _view_or_refusal(cr, collab_id, template_arn):
    """The collaboration's view of the template, or the (code, message) the read is refused with."""
    try:
        return cr.get_collaboration_analysis_template(
            collaborationIdentifier=collab_id, analysisTemplateArn=template_arn
        )["collaborationAnalysisTemplate"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")


def _masked(refusal, **ids):
    """The (code, message) refusal with each run-specific id replaced by its ``<name>`` placeholder."""
    code, message = refusal
    for name, value in ids.items():
        message = (message or "").replace(value, f"<{name}>")
    return code, message


_QUERY = "SELECT region_code FROM sales_source WHERE region_code = :code"


def _collab_template_arns(cr, collab_id):
    arns = []
    token = None
    while True:
        kw = {"collaborationIdentifier": collab_id}
        if token:
            kw["nextToken"] = token
        page = cr.list_collaboration_analysis_templates(**kw)
        arns.extend(s["arn"] for s in page["collaborationAnalysisTemplateSummaries"])
        token = page.get("nextToken")
        if not token:
            return arns


def _until(ctx, read, ok, what):
    """Poll ``read()`` until ``ok(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + max(15.0, min(60.0, ctx.time_left() - 30))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A member's SQL analysis template is visible through the collaboration with its source,
    parameters and creator, follows a description update, and is gone after the template is deleted.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/apireference/API_GetCollaborationAnalysisTemplate.html
    """
    cr = ctx.client("cleanrooms")

    collab = cr.create_collaboration(
        name=ctx.unique_name("sim2real-cat-collab-"),
        description="single member collaboration for template sharing",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]
    collab_id = collab["id"]
    ctx.on_cleanup(_gone_ok(lambda c=collab_id: cr.delete_collaboration(collaborationIdentifier=c),
                            "ResourceNotFoundException"))
    assert _UUID.match(collab_id), f"collaboration id {collab_id!r} is not a UUID"

    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK},
    )["membership"]["id"]
    ctx.on_cleanup(_retire_membership(ctx, cr, collab_id, membership_id))
    assert _UUID.match(membership_id), f"membership id {membership_id!r} is not a UUID"

    params = [{"name": "code", "type": "VARCHAR", "defaultValue": "west"}]
    name = ctx.unique_name("sim2real-cat-tpl-")
    template = cr.create_analysis_template(
        membershipIdentifier=membership_id,
        name=name,
        description="regional filter",
        format="SQL",
        source={"text": _QUERY},
        analysisParameters=params,
        tags={"sim2real": CHECK},
    )["analysisTemplate"]
    template_id, template_arn = template["id"], template["arn"]
    ctx.on_cleanup(_gone_ok(
        lambda m=membership_id, t=template_id: cr.delete_analysis_template(
            membershipIdentifier=m, analysisTemplateIdentifier=t),
        "ResourceNotFoundException"))
    assert _UUID.match(template_id), f"analysis template id {template_id!r} is not a UUID"
    arn_form = re.compile(
        rf"^arn:aws:cleanrooms:{re.escape(ctx.region)}:{ctx.account}:membership/{membership_id}"
        rf"/analysistemplate/{template_id}$"
    )
    assert arn_form.match(template_arn), f"analysis template arn {template_arn!r} has the wrong form"

    expected = {
        "id": template_id,
        "arn": template_arn,
        "name": name,
        "description": "regional filter",
        "collaborationId": collab_id,
        "collaborationArn": collab["arn"],
        "creatorAccountId": ctx.account,
        "format": "SQL",
        "source": {"text": _QUERY},
        "analysisParameters": params,
    }
    _until(
        ctx,
        lambda: _view_or_refusal(cr, collab_id, template_arn),
        lambda v: isinstance(v, dict) and {k: v.get(k) for k in expected} == expected,
        f"GetCollaborationAnalysisTemplate never returned {expected!r}",
    )

    listed = _until(
        ctx,
        lambda: _collab_template_arns(cr, collab_id),
        lambda arns: template_arn in arns,
        "ListCollaborationAnalysisTemplates never listed the member's template",
    )
    assert listed.count(template_arn) == 1, (
        f"ListCollaborationAnalysisTemplates lists the member's template {listed.count(template_arn)} times"
    )

    updated = cr.update_analysis_template(
        membershipIdentifier=membership_id, analysisTemplateIdentifier=template_id,
        description="regional filter, revised",
    )["analysisTemplate"]
    assert updated["description"] == "regional filter, revised", (
        f"UpdateAnalysisTemplate returned description {updated['description']!r}"
    )
    view = _until(
        ctx,
        lambda: cr.get_collaboration_analysis_template(
            collaborationIdentifier=collab_id, analysisTemplateArn=template_arn
        )["collaborationAnalysisTemplate"],
        lambda v: v.get("description") == "regional filter, revised",
        "the collaboration view never showed the revised description",
    )
    assert view["source"] == {"text": _QUERY}, f"the description update changed the source to {view['source']!r}"

    cr.delete_analysis_template(membershipIdentifier=membership_id, analysisTemplateIdentifier=template_id)
    gone = _until(
        ctx,
        lambda: _view_or_refusal(cr, collab_id, template_arn),
        lambda v: not isinstance(v, dict),
        "GetCollaborationAnalysisTemplate still returned the template after its delete",
    )
    got = _masked(gone, template_arn=template_arn, collaboration_id=collab_id)
    want = (
        "ResourceNotFoundException",
        "No analysis template found with ARN <template_arn> for collaboration <collaboration_id>",
    )
    assert got == want, f"GetCollaborationAnalysisTemplate after the delete gave {got!r}, expected {want!r}"
    _until(
        ctx,
        lambda: _collab_template_arns(cr, collab_id),
        lambda arns: template_arn not in arns,
        "ListCollaborationAnalysisTemplates still lists the deleted template",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
