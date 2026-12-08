"""deploy-workload-reads-back-through-well-architected-then-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-workload-reads-back-through-well-architected-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "wellarchitected"]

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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----


def _workload_template(name, notes):
    props = {
        "WorkloadName": name,
        "Description": "Review subject declared by a deploy check",
        "Environment": "PREPRODUCTION",
        "Lenses": ["wellarchitected"],
        "AwsRegions": [{"Ref": "AWS::Region"}],
        "ReviewOwner": "platform-review@example.com",
        "ArchitecturalDesign": "https://example.com/design/overview",
        "Notes": notes,
        "Tags": [{"Key": "sim2real-workload", "Value": "declared"}],
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Subject": {"Type": "AWS::WellArchitected::Workload", "Properties": props}},
        "Outputs": {
            "SubjectRef": {"Value": {"Ref": "Subject"}},
            "SubjectArn": {"Value": {"Fn::GetAtt": ["Subject", "WorkloadArn"]}},
            "SubjectId": {"Value": {"Fn::GetAtt": ["Subject", "WorkloadId"]}},
        },
    })


def _refusal(fn, account):
    """``(code, message with the account masked)`` of the ClientError ``fn()`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), masked(err.get("Message", ""), account)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _listed_arns(wa, name):
    """Every workload ARN ListWorkloads returns for the name prefix, all pages."""
    arns, token = [], None
    while True:
        kw = {"WorkloadNamePrefix": name, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = wa.list_workloads(**kw)
        arns += [w["WorkloadArn"] for w in page.get("WorkloadSummaries", [])
                 if w["WorkloadName"] == name]
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Well-Architected workload reads back through GetWorkload with its template.

    Ref, ARN and id match the service; an in-place Notes update keeps the same workload, and
    deleting the stack leaves GetWorkload answering ResourceNotFound for that id.
    """
    cf = ctx.client("cloudformation")
    wa = ctx.client("wellarchitected")
    stack = ctx.unique_name("sim2real-cfnwa-wl-")
    name = ctx.unique_name("sim2real-cfnwa-wl-subject-")

    stack_id = create_stack(ctx, cf, stack, _workload_template(name, "first revision"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Subject"
    )["StackResourceDetail"]["PhysicalResourceId"]
    workload_id = out["SubjectId"]
    assert re.fullmatch(r"[0-9a-f]{32}", workload_id), (
        f"GetAtt WorkloadId is not 32 lowercase hex characters (length {len(workload_id)})"
    )
    arn = f"arn:{partition}:wellarchitected:{ctx.region}:{ctx.account}:workload/{workload_id}"
    assert (out["SubjectRef"], out["SubjectArn"]) == (arn, arn), (
        f"Ref {out['SubjectRef']!r}, GetAtt WorkloadArn {out['SubjectArn']!r}, expected {arn!r}"
    )
    assert physical == arn, f"physical id {physical!r} != workload ARN {arn!r}"

    listed = until(lambda: _listed_arns(wa, name), bool)
    assert listed == [arn], f"ListWorkloads found {listed!r} for {name!r}, expected [{arn!r}]"

    got = wa.get_workload(WorkloadId=workload_id)["Workload"]
    view = {k: got.get(k) for k in (
        "WorkloadId", "WorkloadArn", "WorkloadName", "Description", "Environment", "Lenses",
        "AwsRegions", "ReviewOwner", "ArchitecturalDesign", "Notes",
    )}
    want = {
        "WorkloadId": workload_id, "WorkloadArn": arn, "WorkloadName": name,
        "Description": "Review subject declared by a deploy check",
        "Environment": "PREPRODUCTION", "Lenses": ["wellarchitected"],
        "AwsRegions": [ctx.region], "ReviewOwner": "platform-review@example.com",
        "ArchitecturalDesign": "https://example.com/design/overview", "Notes": "first revision",
    }
    assert view == want, f"GetWorkload read {view!r}, expected {want!r}"
    resource_tags = wa.list_tags_for_resource(WorkloadArn=arn).get("Tags", {})
    assert resource_tags == {"sim2real": stack, "sim2real-workload": "declared"}, (
        f"workload tags {resource_tags!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_workload_template(name, "second revision"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"notes update ended {status!r}"
    after = until(lambda: wa.get_workload(WorkloadId=workload_id)["Workload"],
                  lambda w: w.get("Notes") == "second revision")
    assert (after["WorkloadArn"], after["Notes"]) == (arn, "second revision"), (
        f"after the update the workload reads {after['WorkloadArn']!r}, {after.get('Notes')!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: wa.get_workload(WorkloadId=workload_id))
    code, message = _refusal(lambda: wa.get_workload(WorkloadId=workload_id), ctx.account)
    # The deleted workload's own id is masked, so only the service's fixed text is compared.
    refused = (code, masked(message, ctx.account, workload_id))
    assert refused == ("ResourceNotFoundException", "[ResourceNotFound] No workload with ID "
                       "<name> was found in account <account>."), (
        f"GetWorkload after the stack delete answered {refused!r}"
    )
    gone = until(lambda: _listed_arns(wa, name), lambda arns: arns == [])
    assert gone == [], f"ListWorkloads still lists {gone!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
