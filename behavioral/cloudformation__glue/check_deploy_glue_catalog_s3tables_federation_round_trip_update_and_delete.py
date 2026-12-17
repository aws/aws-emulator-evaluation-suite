"""deploy-glue-catalog-s3tables-federation-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-glue-catalog-s3tables-federation-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "glue"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_GONE = ("EntityNotFoundException", "Catalog not found.")


def _bucket_name(ctx, prefix):
    """A table bucket name: S3 Tables allows only lowercase letters, digits and hyphens."""
    return ctx.unique_name(prefix).lower().replace("_", "-")


def _make_table_bucket(ctx, s3tables, name):
    """Create the S3 Tables bucket the catalog federates; its delete runs after the stack's."""
    arn = s3tables.create_table_bucket(name=name, tags={"sim2real": name})["arn"]

    def drop():
        try:
            s3tables.delete_table_bucket(tableBucketARN=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn


def _catalog_template(name, bucket_arn, description, params, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Lakehouse": {"Type": "AWS::Glue::Catalog", "Properties": {
            "Name": name,
            "Description": description,
            "Parameters": params,
            "FederatedCatalog": {"ConnectionName": "aws:s3tables", "Identifier": bucket_arn},
            "CreateDatabaseDefaultPermissions": [],
            "CreateTableDefaultPermissions": [],
            "Tags": [{"Key": "sim2real-label", "Value": label}],
        }}},
        "Outputs": {
            "CatalogRef": {"Value": {"Ref": "Lakehouse"}},
            "CatalogArn": {"Value": {"Fn::GetAtt": ["Lakehouse", "ResourceArn"]}},
            "CatalogIdAtt": {"Value": {"Fn::GetAtt": ["Lakehouse", "CatalogId"]}},
        },
    })


def _listed_arns(glue, name):
    """ResourceArn of every GetCatalogs entry named ``name``, across all pages."""
    found, token = [], None
    while True:
        page = glue.get_catalogs(**({"NextToken": token} if token else {}))
        found += [c.get("ResourceArn") for c in page["CatalogList"] if c["Name"] == name]
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Glue catalog federating an S3 table bucket reads back through Glue.

    Ref, GetAtt and every templated property match Glue; an in-place update changes the same
    catalog, and deleting the stack makes GetCatalog answer EntityNotFoundException.
    """
    cf = ctx.client("cloudformation")
    glue = ctx.client("glue")
    s3tables = ctx.client("s3tables")
    bucket_arn = _make_table_bucket(ctx, s3tables, _bucket_name(ctx, "sim2real-cfncat-tb-"))
    name = ctx.unique_name("sim2real-cfncat-").lower().replace("_", "-")
    stack = ctx.unique_name("sim2real-cfncat-stack-")
    first = {"tier": "bronze", "owner": "lake-team"}

    stack_id = create_stack(ctx, cf, stack, _catalog_template(
        name, bucket_arn, "federated tables, first revision", first, "initial"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:catalog/{name}"

    # Ref against an independent, paginated list; GetCatalogs may lag the create.
    listed = until(lambda: _listed_arns(glue, name), bool)
    assert listed == [arn], f"GetCatalogs lists {listed!r} for {name!r}, expected [{arn!r}]"
    assert (out["CatalogRef"], out["CatalogArn"]) == (arn, arn), (
        f"Ref {out['CatalogRef']!r} and GetAtt ResourceArn {out['CatalogArn']!r}, expected {arn!r}"
    )

    got = glue.get_catalog(CatalogId=name)["Catalog"]
    assert got["CatalogId"] == out["CatalogIdAtt"], (
        f"GetCatalog CatalogId {got['CatalogId']!r} != GetAtt CatalogId {out['CatalogIdAtt']!r}"
    )
    keys = ("Name", "ResourceArn", "Description", "Parameters",
            "CreateDatabaseDefaultPermissions", "CreateTableDefaultPermissions")
    seen = {k: got.get(k) for k in keys}
    want = {"Name": name, "ResourceArn": arn, "Description": "federated tables, first revision",
            "Parameters": first, "CreateDatabaseDefaultPermissions": [],
            "CreateTableDefaultPermissions": []}
    assert seen == want, f"GetCatalog reads {seen!r}, expected {want!r}"
    fed = {k: got.get("FederatedCatalog", {}).get(k) for k in ("ConnectionName", "Identifier")}
    assert fed == {"ConnectionName": "aws:s3tables", "Identifier": bucket_arn}, (
        f"FederatedCatalog reads {fed!r}"
    )
    catalog_tags = glue.get_tags(ResourceArn=arn)["Tags"]
    assert catalog_tags == {"sim2real": stack, "sim2real-label": "initial"}, (
        f"catalog tags {catalog_tags!r}"
    )

    # Description, Parameters and Tags update without interruption: same catalog, same CreateTime.
    second = {"tier": "silver"}
    cf.update_stack(StackName=stack_id, TemplateBody=_catalog_template(
        name, bucket_arn, "federated tables, second revision", second, "updated"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = glue.get_catalog(CatalogId=name)["Catalog"]
    seen = {k: after.get(k) for k in keys + ("CreateTime",)}
    want.update(Description="federated tables, second revision", Parameters=second,
                CreateTime=got["CreateTime"])
    assert seen == want, f"after the update GetCatalog reads {seen!r}, expected {want!r}"
    fed = {k: after.get("FederatedCatalog", {}).get(k) for k in ("ConnectionName", "Identifier")}
    assert fed == {"ConnectionName": "aws:s3tables", "Identifier": bucket_arn}, (
        f"after the update FederatedCatalog reads {fed!r}"
    )
    catalog_tags = until(lambda: glue.get_tags(ResourceArn=arn)["Tags"],
                         lambda t: t.get("sim2real-label") != "initial")
    assert catalog_tags == {"sim2real": stack, "sim2real-label": "updated"}, (
        f"tags after the update {catalog_tags!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: glue.get_catalog(CatalogId=name))
    expect_error(lambda: glue.get_catalog(CatalogId=name), *_GONE)
    gone = until(lambda: _listed_arns(glue, name), lambda arns: not arns)
    assert gone == [], f"GetCatalogs still lists {gone!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
