"""deploy-cfn-lakeformation-tagassociation-value-outside-tag-values-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-tagassociation-value-outside-tag-values-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lakeformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; a ``key`` the output lacks fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged with the stack name, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_REFUSED = (
    "Resource of type 'AWS::LakeFormation::TagAssociation' with identifier 'ResourceModel("
    "resource=Resource(catalog=null, database=DatabaseResource(catalogId=<account>, name=<name>), "
    "table=null, tableWithColumns=null), lFTags=[LFTagPair(catalogId=<account>, tagKey=<name>, "
    "tagValues=[medium])], resourceIdentifier=null, tagsIdentifier=null)' did not stabilize.",
    "NotStabilized",
)


def _assign_template(key, database, value):
    acct = {"Ref": "AWS::AccountId"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Sensitivity": {"Type": "AWS::LakeFormation::Tag", "Properties": {
                "CatalogId": acct, "TagKey": key, "TagValues": ["low", "high"]}},
            "Db": {"Type": "AWS::Glue::Database", "Properties": {
                "CatalogId": acct, "DatabaseInput": {"Name": database}}},
            "DbSensitivity": {"Type": "AWS::LakeFormation::TagAssociation", "Properties": {
                "Resource": {"Database": {"CatalogId": acct, "Name": {"Ref": "Db"}}},
                "LFTags": [{"CatalogId": acct, "TagKey": {"Ref": "Sensitivity"},
                            "TagValues": [value]}]}},
        },
    })


def _assigned(lf, account, database):
    got = lf.get_resource_lf_tags(CatalogId=account, ShowAssignedLFTags=True,
                                  Resource={"Database": {"CatalogId": account, "Name": database}})
    return sorted((t["TagKey"], tuple(sorted(t["TagValues"])))
                  for t in got.get("LFTagOnDatabase") or [])


# requires:lakeformation-admin: only a data lake administrator may create the LF-tag it assigns.
@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "requires:lakeformation-admin")
def run(ctx) -> None:
    """A CloudFormation LF-tag association naming a value the LF-tag does not allow fails, and the
    database carries no LF-tag, while the same template with an allowed value assigns it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-tagassociation.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    acct = ctx.account

    # Positive control: the same template, the one value an allowed one.
    good_key = ctx.unique_name("sim2real-lfsens-ok-")
    good_db = ctx.unique_name("sim2real_lfsens_ok_")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlfsens-ok-"),
                           _assign_template(good_key, good_db, "high"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    assert _assigned(lf, acct, good_db) == [(good_key, ("high",))], (
        f"control database carries {_assigned(lf, acct, good_db)!r}"
    )

    # The break: "medium" is not one of the LF-tag's values. Rollback is held so the database the
    # association targeted is still there to read.
    bad_key = ctx.unique_name("sim2real-lfsens-bad-")
    bad_db = ctx.unique_name("sim2real_lfsens_bad_")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlfsens-bad-"),
                          _assign_template(bad_key, bad_db, "medium"), OnFailure="DO_NOTHING")
    status = wait_stack(cf, bad_id)
    assert status == "CREATE_FAILED", (
        f"stack with an undeclared value ended {status!r}: "
        f"{decisive_rows(stack_events(cf, bad_id))!r}"
    )
    events = stack_events(cf, bad_id)
    rows = decisive_rows(events, "Sensitivity", "Db", "DbSensitivity")
    assert ("DbSensitivity", "CREATE_FAILED") in rows and (
        "Sensitivity", "CREATE_COMPLETE") in rows and ("Db", "CREATE_COMPLETE") in rows, (
        f"resource outcomes {rows!r}"
    )
    got = handler_reason(failed_reason(events, "DbSensitivity"), acct, bad_key, bad_db)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # The effect is absent: the database exists and carries no LF-tag at all.
    assert _assigned(lf, acct, bad_db) == [], (
        f"refused association left {_assigned(lf, acct, bad_db)!r} on the database"
    )
    tag = lf.get_lf_tag(CatalogId=acct, TagKey=bad_key)
    assert sorted(tag["TagValues"]) == ["high", "low"], (
        f"the refused value widened the LF-tag to {tag['TagValues']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
