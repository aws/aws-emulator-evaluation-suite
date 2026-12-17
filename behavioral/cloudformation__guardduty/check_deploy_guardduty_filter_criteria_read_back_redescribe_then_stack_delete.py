"""deploy-guardduty-filter-criteria-read-back-redescribe-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-guardduty-filter-criteria-read-back-redescribe-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "guardduty"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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

_FILTER_GONE = (
    "BadRequestException", "The request is rejected since no such resource found.",
)


def _the_detector(gd):
    """The Region's single GuardDuty detector; zero or several fail."""
    detectors = paginate(gd, "list_detectors", "DetectorIds")
    assert len(detectors) == 1, (
        f"ListDetectors returned {len(detectors)} detectors; this check runs under the account's "
        f"single detector (requires:guardduty-detector)"
    )
    return detectors[0]


def _filter_stack(filter_name, description, min_severity):
    finding_filter = {"Type": "AWS::GuardDuty::Filter", "Properties": {
        "DetectorId": {"Ref": "Detector"},
        "Name": filter_name,
        "Description": description,
        "Action": "NOOP",
        "Rank": 1,
        "FindingCriteria": {"Criterion": {
            "severity": {"Gte": min_severity},
            "type": {"Eq": ["Recon:EC2/PortProbeUnprotectedPort"]},
        }},
        "Tags": [{"Key": "sim2real-filter", "Value": "port-probes"}],
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Detector": {"Type": "String"}},
        "Resources": {"Probes": finding_filter},
        "Outputs": {"FilterRef": {"Value": {"Ref": "Probes"}}},
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:guardduty-detector")
def run(ctx) -> None:
    """A CloudFormation GuardDuty Filter reads back through GuardDuty and is updated in place.

    Action, rank, description, finding criteria and tags match the template; an update rewrites
    the same filter's description and criteria, and deleting the stack removes the filter.
    """
    cf = ctx.client("cloudformation")
    gd = ctx.client("guardduty")
    detector = _the_detector(gd)
    stack = ctx.unique_name("sim2real-cfngdfilter-")
    filter_name = ctx.unique_name("sim2real-probes-")

    params = [{"ParameterKey": "Detector", "ParameterValue": detector}]
    template = _filter_stack(filter_name, "port probes (high severity)", 7)
    stack_id = create_stack(ctx, cf, stack, template, Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    ref = stack_outputs(cf, stack_id)["FilterRef"]
    assert ref == filter_name, f"Ref {ref!r} is not the filter's name {filter_name!r}"

    # Ref against the detector's own filter listing, polled until it settles.
    names = until(lambda: paginate(gd, "list_filters", "FilterNames", DetectorId=detector),
                  lambda found: ref in found)
    assert names.count(ref) == 1, f"the filter is listed {names.count(ref)} times"

    probe_type = ["Recon:EC2/PortProbeUnprotectedPort"]
    tag_set = {
        "sim2real": stack, "sim2real-filter": "port-probes",
        "aws:cloudformation:stack-name": stack, "aws:cloudformation:logical-id": "Probes",
        "aws:cloudformation:stack-id": stack_id,
    }
    first = gd.get_filter(DetectorId=detector, FilterName=ref)
    seen = {k: first.get(k) for k in ("Name", "Description", "Action", "Rank",
                                      "FindingCriteria", "Tags", "Version")}
    # GuardDuty answers each legacy operator together with its long-form twin.
    expected = {
        "Name": filter_name, "Description": "port probes (high severity)", "Action": "NOOP",
        "Rank": 1, "Tags": tag_set, "Version": 1,
        "FindingCriteria": {"Criterion": {
            "severity": {"Gte": 7, "GreaterThanOrEqual": 7},
            "type": {"Eq": probe_type, "Equals": probe_type},
        }},
    }
    assert seen == expected, f"GetFilter read {seen!r}, expected {expected!r}"

    partition = stack_id.split(":")[1]
    filter_arn = (f"arn:{partition}:guardduty:{ctx.region}:{ctx.account}:detector/{detector}"
                  f"/filter/{filter_name}")
    arn_tags = gd.list_tags_for_resource(ResourceArn=filter_arn)["Tags"]
    assert arn_tags == tag_set, f"tags read by the filter's ARN {arn_tags!r}"

    cf.update_stack(StackName=stack_id, Parameters=params,
                    TemplateBody=_filter_stack(filter_name, "port probes (medium and up)", 4))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second = gd.get_filter(DetectorId=detector, FilterName=ref)
    seen = {k: second.get(k) for k in ("Description", "FindingCriteria", "CreatedAt")}
    expected = {
        "Description": "port probes (medium and up)", "CreatedAt": first["CreatedAt"],
        "FindingCriteria": {"Criterion": {
            "severity": {"Gte": 4, "GreaterThanOrEqual": 4},
            "type": {"Eq": probe_type, "Equals": probe_type},
        }},
    }
    assert seen == expected, f"after the update GetFilter read {seen!r}, expected {expected!r}"

    delete_stack(cf, stack_id)

    def read_filter():
        return gd.get_filter(DetectorId=detector, FilterName=ref)

    until_raises(read_filter)
    expect_error(read_filter, *_FILTER_GONE)
    remaining = until(lambda: paginate(gd, "list_filters", "FilterNames", DetectorId=detector),
                      lambda found: ref not in found)
    assert ref not in remaining, "the deleted filter is still listed"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
