"""deploy-cfn-lakeformation-tagassociation-database-table-columns-round-trip-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-tagassociation-database-table-columns-round-trip-and-delete"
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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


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


# ---- Check-specific: the template, then run(). ----

_NOT_FOUND = "EntityNotFoundException"


def _pair(values):
    return [{"CatalogId": {"Ref": "AWS::AccountId"}, "TagKey": {"Ref": "Tier"},
             "TagValues": values}]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _catalog_template(key, database, table, with_column_tag=True):
    acct = {"Ref": "AWS::AccountId"}
    # Retained, so a stack delete removes only the associations and their absence is readable.
    resources = {
        "Tier": {"Type": "AWS::LakeFormation::Tag", "DeletionPolicy": "Retain", "Properties": {
            "CatalogId": acct, "TagKey": key, "TagValues": ["gold", "silver", "bronze"]}},
        "Db": {"Type": "AWS::Glue::Database", "DeletionPolicy": "Retain", "Properties": {
            "CatalogId": acct, "DatabaseInput": {"Name": database}}},
        "Tbl": {"Type": "AWS::Glue::Table", "DeletionPolicy": "Retain", "Properties": {
            "CatalogId": acct, "DatabaseName": {"Ref": "Db"},
            "TableInput": {"Name": table, "TableType": "EXTERNAL_TABLE",
                           "StorageDescriptor": {"Columns": [
                               {"Name": "region", "Type": "string"},
                               {"Name": "amount", "Type": "int"}]}}}},
        "DbTier": {"Type": "AWS::LakeFormation::TagAssociation", "Properties": {
            "Resource": {"Database": {"CatalogId": acct, "Name": {"Ref": "Db"}}},
            "LFTags": _pair(["gold"])}},
        "TblTier": {"Type": "AWS::LakeFormation::TagAssociation", "Properties": {
            "Resource": {"Table": {"CatalogId": acct, "DatabaseName": {"Ref": "Db"},
                                   "Name": {"Ref": "Tbl"}}},
            "LFTags": _pair(["silver"])}},
    }
    if with_column_tag:
        resources["ColTier"] = {"Type": "AWS::LakeFormation::TagAssociation", "Properties": {
            "Resource": {"TableWithColumns": {"CatalogId": acct, "DatabaseName": {"Ref": "Db"},
                                              "Name": {"Ref": "Tbl"}, "ColumnNames": ["amount"]}},
            "LFTags": _pair(["bronze"])}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "DbTierRef": {"Value": {"Ref": "DbTier"}},
            "DbTierResource": {"Value": {"Fn::GetAtt": ["DbTier", "ResourceIdentifier"]}},
            "DbTierTags": {"Value": {"Fn::GetAtt": ["DbTier", "TagsIdentifier"]}},
        },
    })


def _pairs(rows):
    """``{TagKey: sorted values}`` of an LFTagsList, with its CatalogIds."""
    return {r["TagKey"]: (r["CatalogId"], sorted(r["TagValues"])) for r in rows or []}


def _columns(rows):
    """``{column: {TagKey: values}}`` for each column carrying an assigned LF-tag."""
    return {c["Name"]: _pairs(c["LFTags"]) for c in rows or [] if c.get("LFTags")}


# requires:lakeformation-admin: only a data lake administrator may create the LF-tag it assigns.
@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:lakeformation-admin")
def run(ctx) -> None:
    """CloudFormation LF-tag associations on a database, a table and a column read back assigned,
    make both findable by tag, drop the column's alone on update, and on stack delete leave the
    retained database and table untagged and no longer found by tag.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-tagassociation.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    glue = ctx.client("glue")
    stack = ctx.unique_name("sim2real-cfnlfassoc-")
    key = ctx.unique_name("sim2real-lftier-")
    database = ctx.unique_name("sim2real_lfassoc_db_")
    table = "sales"
    acct = ctx.account
    db_res = {"Database": {"CatalogId": acct, "Name": database}}
    tbl_res = {"Table": {"CatalogId": acct, "DatabaseName": database, "Name": table}}
    col_res = {"TableWithColumns": {"CatalogId": acct, "DatabaseName": database, "Name": table,
                                    "ColumnNames": ["amount"]}}

    # Registered before the stack, so they run after its delete: the tag goes last.
    ctx.on_cleanup(_teardown(lambda: lf.delete_lf_tag(CatalogId=acct, TagKey=key), _NOT_FOUND))
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_database(CatalogId=acct, Name=database), _NOT_FOUND))
    stack_id = create_stack(ctx, cf, stack, _catalog_template(key, database, table))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    resource_id = json.loads(out["DbTierResource"])
    assert resource_id.get("Database") == {"CatalogId": acct, "Name": database}, (
        f"GetAtt ResourceIdentifier names {resource_id!r}"
    )
    tag_ids = json.loads(out["DbTierTags"])
    assert [t.get("TagKey") for t in tag_ids] == [key], f"GetAtt TagsIdentifier {tag_ids!r}"
    assert out["DbTierRef"] == f"{out['DbTierResource']}|{out['DbTierTags']}", (
        f"Ref {out['DbTierRef']!r} is not ResourceIdentifier|TagsIdentifier"
    )

    # Each association, read through the read handler's GetResourceLFTags, assigned values only.
    on_db = lf.get_resource_lf_tags(CatalogId=acct, Resource=db_res, ShowAssignedLFTags=True)
    assert _pairs(on_db.get("LFTagOnDatabase")) == {key: (acct, ["gold"])}, (
        f"database carries {on_db.get('LFTagOnDatabase')!r}"
    )
    on_tbl = lf.get_resource_lf_tags(CatalogId=acct, Resource=tbl_res, ShowAssignedLFTags=True)
    assert _pairs(on_tbl.get("LFTagsOnTable")) == {key: (acct, ["silver"])}, (
        f"table carries {on_tbl.get('LFTagsOnTable')!r}"
    )
    on_col = lf.get_resource_lf_tags(CatalogId=acct, Resource=col_res, ShowAssignedLFTags=True)
    assert _columns(on_col.get("LFTagsOnColumns")) == {"amount": {key: (acct, ["bronze"])}}, (
        f"columns carry {on_col.get('LFTagsOnColumns')!r}"
    )

    # The use: tag-based search finds the database by its value and the table by its own.
    dbs = until(lambda: [d["Database"]["Name"] for d in paginate(
        lf, "search_databases_by_lf_tags", "DatabaseList", CatalogId=acct,
        Expression=[{"TagKey": key, "TagValues": ["gold"]}])], lambda r: database in r)
    assert dbs == [database], f"databases tagged gold: {dbs!r}"
    tables = until(lambda: [(t["Table"]["DatabaseName"], t["Table"]["Name"]) for t in paginate(
        lf, "search_tables_by_lf_tags", "TableList", CatalogId=acct,
        Expression=[{"TagKey": key, "TagValues": ["silver"]}])], lambda r: bool(r))
    assert tables == [(database, table)], f"tables tagged silver: {tables!r}"

    # Child first: an update dropping the column association clears that column, nothing else.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_catalog_template(key, database, table, with_column_tag=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"association-dropping update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after_col = until(
        lambda: lf.get_resource_lf_tags(CatalogId=acct, Resource=col_res,
                                        ShowAssignedLFTags=True).get("LFTagsOnColumns"),
        lambda r: not _columns(r))
    assert _columns(after_col) == {}, f"column still carries {after_col!r}"
    still = lf.get_resource_lf_tags(CatalogId=acct, Resource=tbl_res, ShowAssignedLFTags=True)
    assert _pairs(still.get("LFTagsOnTable")) == {key: (acct, ["silver"])}, (
        f"after the column update the table carries {still.get('LFTagsOnTable')!r}"
    )

    # The stack delete removes the associations from the resources it leaves in place.
    delete_stack(cf, stack_id)
    left_db = until(
        lambda: lf.get_resource_lf_tags(CatalogId=acct, Resource=db_res,
                                        ShowAssignedLFTags=True).get("LFTagOnDatabase"),
        lambda r: not _pairs(r))
    assert _pairs(left_db) == {}, f"retained database still carries {left_db!r}"
    left_tbl = lf.get_resource_lf_tags(CatalogId=acct, Resource=tbl_res, ShowAssignedLFTags=True)
    assert _pairs(left_tbl.get("LFTagsOnTable")) == {}, (
        f"retained table still carries {left_tbl.get('LFTagsOnTable')!r}"
    )
    dbs = until(lambda: paginate(
        lf, "search_databases_by_lf_tags", "DatabaseList", CatalogId=acct,
        Expression=[{"TagKey": key, "TagValues": ["gold"]}]), lambda r: r == [])
    assert dbs == [], f"databases still found by gold: {dbs!r}"
    tables = until(lambda: paginate(
        lf, "search_tables_by_lf_tags", "TableList", CatalogId=acct,
        Expression=[{"TagKey": key, "TagValues": ["silver"]}]), lambda r: r == [])
    assert tables == [], f"tables still found by silver: {tables!r}"
    kept = lf.get_lf_tag(CatalogId=acct, TagKey=key)
    assert sorted(kept["TagValues"]) == ["bronze", "gold", "silver"], f"retained tag {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
