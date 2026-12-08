"""deploy-glue-user-defined-function-round-trip-child-drop-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-glue-user-defined-function-round-trip-child-drop-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "glue"]

# ---- CloudFormation helpers ----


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


# Glue's not-found answer for a function names neither the function nor its database.
_FUNCTION_MISSING = ("EntityNotFoundException", "Cannot find function.")


def _database_missing(db):
    return ("EntityNotFoundException", f"Database {db} not found.")


def _udf_template(db, fn, class_name, owner, jar_uri, with_udf=True):
    resources = {"Catalog": {"Type": "AWS::Glue::Database", "Properties": {
        "CatalogId": {"Ref": "AWS::AccountId"},
        "DatabaseInput": {"Name": db, "Description": "holds one hive function"},
    }}}
    outputs = {"DatabaseRef": {"Value": {"Ref": "Catalog"}}}
    if with_udf:
        resources["Fn"] = {"Type": "AWS::Glue::UserDefinedFunction", "Properties": {
            "DatabaseName": {"Ref": "Catalog"},
            "FunctionName": fn,
            "ClassName": class_name,
            "OwnerName": owner,
            "OwnerType": "ROLE",
            "FunctionType": "REGULAR_FUNCTION",
            "ResourceUris": [{"ResourceType": "JAR", "Uri": jar_uri}],
        }}
        outputs["FnRef"] = {"Value": {"Ref": "Fn"}}
        outputs["FnArn"] = {"Value": {"Fn::GetAtt": ["Fn", "Arn"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _listed_functions(glue, db):
    rows = paginate(glue, "get_user_defined_functions", "UserDefinedFunctions",
                    DatabaseName=db, Pattern=".*")
    return sorted(r["FunctionName"] for r in rows)


def _function_view(glue, db, fn):
    udf = glue.get_user_defined_function(DatabaseName=db, FunctionName=fn)["UserDefinedFunction"]
    view = {k: udf.get(k) for k in ("FunctionName", "DatabaseName", "ClassName", "OwnerName",
                                    "OwnerType", "FunctionType", "CatalogId")}
    view["ResourceUris"] = [(u["ResourceType"], u["Uri"]) for u in udf.get("ResourceUris", [])]
    return view


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Glue function reads back through GetUserDefinedFunction with every templated field.

    An in-place update keeps the same function; dropping it leaves its database; deleting the stack
    removes the database.
    """
    cf = ctx.client("cloudformation")
    glue = ctx.client("glue")
    stack = ctx.unique_name("sim2real-cfnudf-rt-")
    db = ctx.unique_name("sim2real_cfnudf_db_")
    fn = ctx.unique_name("sim2real_cfnudf_fn_")
    jar = f"s3://{stack}-jars/hive/udfs.jar"

    stack_id = create_stack(ctx, cf, stack,
                            _udf_template(db, fn, "org.example.hive.UpperCase", "etl-role", jar))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:userDefinedFunction/{db}/{fn}"

    # Ref and GetAtt Arn are the function's ARN; the name appears in the database's own listing.
    assert (out["FnRef"], out["FnArn"], out["DatabaseRef"]) == (arn, arn, db), (
        f"Ref {out['FnRef']!r}, GetAtt Arn {out['FnArn']!r}, database Ref {out['DatabaseRef']!r}; "
        f"expected function ARN {arn!r} and database {db!r}"
    )
    listed = until(lambda: _listed_functions(glue, db), bool)
    assert listed == [fn], f"GetUserDefinedFunctions in {db!r} lists {listed!r}, expected [{fn!r}]"

    view = _function_view(glue, db, fn)
    want = {"FunctionName": fn, "DatabaseName": db, "ClassName": "org.example.hive.UpperCase",
            "OwnerName": "etl-role", "OwnerType": "ROLE", "FunctionType": "REGULAR_FUNCTION",
            "CatalogId": ctx.account, "ResourceUris": [("JAR", jar)]}
    assert view == want, f"GetUserDefinedFunction reads {view!r}, expected {want!r}"

    # ClassName and OwnerName update without interruption: the function under the same ARN.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_udf_template(db, fn, "org.example.hive.LowerCase", "etl-team",
                                               jar))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"in-place update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    view = _function_view(glue, db, fn)
    want.update(ClassName="org.example.hive.LowerCase", OwnerName="etl-team")
    assert (view, stack_outputs(cf, stack_id)["FnRef"]) == (want, arn), (
        f"after the update GetUserDefinedFunction reads {view!r}, expected {want!r} under {arn!r}"
    )

    # Child before parent: an update dropping the function removes it while its database answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_udf_template(db, fn, "org.example.hive.LowerCase", "etl-team",
                                               jar, with_udf=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"function-dropping update ended {status!r}"
    expect_error(lambda: glue.get_user_defined_function(DatabaseName=db, FunctionName=fn),
                 *_FUNCTION_MISSING)
    still = glue.get_database(Name=db)["Database"]["Name"]
    assert still == db, f"the database reads {still!r} after its function was dropped"
    listed = until(lambda: _listed_functions(glue, db), lambda r: r == [])
    assert listed == [], f"the dropped function still lists: {listed!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: glue.get_database(Name=db))
    expect_error(lambda: glue.get_database(Name=db), *_database_missing(db))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
