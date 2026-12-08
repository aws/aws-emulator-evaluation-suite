"""deploy-glue-workflow-round-trip-start-refused-without-trigger-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-glue-workflow-round-trip-start-refused-without-trigger-and-stack-delete"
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

_WORKFLOW_MISSING = ("EntityNotFoundException", "Entity not found")
_RUN_TERMINAL = frozenset({"COMPLETED", "STOPPED", "ERROR"})


def _no_trigger(name):
    return ("InvalidInputException", f"Workflow {name} doesn't have any starting trigger.")


def _crawler_role_policy():
    """Read the crawled prefix and write the catalog database; nothing else."""
    db_arn = "arn:${AWS::Partition}:glue:${AWS::Region}:${AWS::AccountId}"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"],
         "Resource": {"Fn::Sub": "arn:${AWS::Partition}:s3:::${Landing}"}},
        {"Effect": "Allow", "Action": ["s3:GetObject"],
         "Resource": {"Fn::Sub": "arn:${AWS::Partition}:s3:::${Landing}/*"}},
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "glue:CreateTable",
                    "glue:UpdateTable", "glue:GetPartitions", "glue:BatchGetPartition",
                    "glue:BatchCreatePartition"],
         "Resource": [{"Fn::Sub": f"{db_arn}:catalog"},
                      {"Fn::Sub": f"{db_arn}:database/${{Catalog}}"},
                      {"Fn::Sub": f"{db_arn}:table/${{Catalog}}/*"}]},
    ]}


def _workflow_template(name, description, max_runs, run_properties, crawler, database,
                       trigger=None):
    """The workflow plus a crawler over an empty prefix; ``trigger`` adds its ON_DEMAND start."""
    resources = {
        "Flow": {"Type": "AWS::Glue::Workflow", "Properties": {
            "Name": name,
            "Description": description,
            "MaxConcurrentRuns": max_runs,
            "DefaultRunProperties": run_properties,
            "Tags": {"sim2real-workflow": name},
        }},
        "Landing": {"Type": "AWS::S3::Bucket"},
        "Catalog": {"Type": "AWS::Glue::Database", "Properties": {
            "CatalogId": {"Ref": "AWS::AccountId"}, "DatabaseInput": {"Name": database}}},
        "CrawlerRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "crawl-landing",
                          "PolicyDocument": _crawler_role_policy()}],
        }},
        "Crawl": {"Type": "AWS::Glue::Crawler", "Properties": {
            "Name": crawler,
            "Role": {"Fn::GetAtt": ["CrawlerRole", "Arn"]},
            "DatabaseName": {"Ref": "Catalog"},
            "Targets": {"S3Targets": [{"Path": {"Fn::Sub": "s3://${Landing}/incoming/"}}]},
        }},
    }
    if trigger is not None:
        resources["Kickoff"] = {"Type": "AWS::Glue::Trigger", "Properties": {
            "Name": trigger,
            "Type": "ON_DEMAND",
            "WorkflowName": {"Ref": "Flow"},
            "Actions": [{"CrawlerName": {"Ref": "Crawl"}}],
        }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {"FlowRef": {"Value": {"Ref": "Flow"}}},
    })


def _listed_workflows(glue, name):
    return [w for w in paginate(glue, "list_workflows", "Workflows") if w == name]


def _crawler_idle(glue, crawler, timeout_s=900.0):
    """Teardown guard: wait until the crawler is READY so the stack delete never meets a crawl.

    A crawler already gone is done; every other error propagates.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            state = glue.get_crawler(Name=crawler)["Crawler"]["State"]
        except glue.exceptions.EntityNotFoundException:
            return
        if state == "READY":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"crawler {crawler} still {state!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A stack's Glue workflow reads back through GetWorkflow and updates in place. A start is
    refused while it has no starting trigger; once an update adds an ON_DEMAND trigger the same
    start runs the crawler with the template's run properties. Deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    glue = ctx.client("glue")
    stack = ctx.unique_name("sim2real-cfnwf-rt-")
    name = ctx.unique_name("sim2real-cfnwf-rt-w-")
    crawler = ctx.unique_name("sim2real-cfnwf-rt-c-")
    database = ctx.unique_name("sim2real_cfnwf_rt_db_").lower().replace("-", "_")
    trigger = ctx.unique_name("sim2real-cfnwf-rt-t-")
    first = {"source_zone": "raw", "batch": "daily"}
    second = {"source_zone": "curated", "batch": "hourly"}

    def template(description, max_runs, props, with_trigger=False):
        return _workflow_template(name, description, max_runs, props, crawler, database,
                                  trigger if with_trigger else None)

    stack_id = create_stack(ctx, cf, stack, template("ingest chain", 2, first),
                            Capabilities=["CAPABILITY_IAM"])
    # Registered after the stack's own delete, so it runs first: no crawl is left running.
    ctx.on_cleanup(lambda: _crawler_idle(glue, crawler))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:glue:{ctx.region}:{ctx.account}:workflow/{name}"

    # Ref is the workflow name, found by an independent paginated listing.
    listed = until(lambda: _listed_workflows(glue, name), bool)
    assert (out["FlowRef"], listed) == (name, [name]), (
        f"Ref {out['FlowRef']!r}, ListWorkflows {listed!r}, expected {name!r}"
    )
    wf = glue.get_workflow(Name=name)["Workflow"]
    view = {k: wf.get(k) for k in ("Name", "Description", "MaxConcurrentRuns",
                                   "DefaultRunProperties")}
    want = {"Name": name, "Description": "ingest chain", "MaxConcurrentRuns": 2,
            "DefaultRunProperties": first}
    assert view == want, f"GetWorkflow reads {view!r}, expected {want!r}"
    created = wf["CreatedOn"]
    wf_tags = until(lambda: glue.get_tags(ResourceArn=arn).get("Tags", {}),
                    lambda t: "sim2real-workflow" in t)
    assert wf_tags == {"sim2real": stack, "sim2real-workflow": name}, (
        f"GetTags on the workflow reads {wf_tags!r}"
    )

    # Every mutable property updates in place: the same workflow (CreatedOn), new values.
    cf.update_stack(StackName=stack_id, TemplateBody=template("ingest chain v2", 3, second),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"in-place update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    wf = glue.get_workflow(Name=name)["Workflow"]
    view = {k: wf.get(k) for k in ("Description", "MaxConcurrentRuns", "DefaultRunProperties",
                                   "CreatedOn")}
    want = {"Description": "ingest chain v2", "MaxConcurrentRuns": 3,
            "DefaultRunProperties": second, "CreatedOn": created}
    assert view == want, f"after the update GetWorkflow reads {view!r}, expected {want!r}"

    # Refusal: with no starting trigger the run engine refuses the start and records no run.
    expect_error(lambda: glue.start_workflow_run(Name=name), *_no_trigger(name))
    runs = paginate(glue, "get_workflow_runs", "Runs", Name=name)
    assert runs == [], f"GetWorkflowRuns lists {len(runs)} run(s) after the refused start"

    # Restore exactly the missing trigger: the graph gains it, wired to the crawler.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=template("ingest chain v2", 3, second, with_trigger=True),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"trigger update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    graph = glue.get_workflow(Name=name, IncludeGraph=True)["Workflow"]["Graph"]
    nodes = sorted((n["Type"], n["Name"]) for n in graph.get("Nodes", []))
    assert nodes == sorted([("TRIGGER", trigger), ("CRAWLER", crawler)]), (
        f"workflow graph nodes {nodes!r}"
    )

    # The identical start now succeeds; the run carries the template's DefaultRunProperties and
    # finishes with its one crawler action succeeded.
    run_id = glue.start_workflow_run(Name=name)["RunId"]
    props = glue.get_workflow_run_properties(Name=name, RunId=run_id)["RunProperties"]
    assert props == second, f"the run's properties read {props!r}, expected {second!r}"
    done = until(lambda: glue.get_workflow_run(Name=name, RunId=run_id)["Run"],
                 lambda r: r["Status"] in _RUN_TERMINAL, timeout_s=900.0)
    stats = {k: done.get("Statistics", {}).get(k) for k in ("TotalActions", "SucceededActions",
                                                            "FailedActions")}
    assert (done["Status"], stats) == (
        "COMPLETED", {"TotalActions": 1, "SucceededActions": 1, "FailedActions": 0}
    ), f"workflow run ended {done['Status']!r} with {stats!r}"
    runs = [r["WorkflowRunId"] for r in paginate(glue, "get_workflow_runs", "Runs", Name=name)]
    assert runs == [run_id], f"GetWorkflowRuns lists {len(runs)} run(s), expected the one started"
    _crawler_idle(glue, crawler)
    last = glue.get_crawler(Name=crawler)["Crawler"].get("LastCrawl", {}).get("Status")
    assert last == "SUCCEEDED", f"the crawler's last crawl reads {last!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: glue.get_workflow(Name=name))
    expect_error(lambda: glue.get_workflow(Name=name), *_WORKFLOW_MISSING)
    listed = until(lambda: _listed_workflows(glue, name), lambda r: r == [])
    assert listed == [], f"the deleted workflow still lists: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
