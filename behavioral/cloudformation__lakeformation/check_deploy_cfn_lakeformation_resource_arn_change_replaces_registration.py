"""deploy-cfn-lakeformation-resource-arn-change-replaces-registration."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-resource-arn-change-replaces-registration"
GROUP = "deploy"
SERVICES = ["cloudformation", "lakeformation"]

# ---- CloudFormation helpers. ----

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

_UNREGISTERED = ("EntityNotFoundException", "Entity not found")


def _bucket_arn(logical_id):
    return {"Fn::Sub": "arn:${AWS::Partition}:s3:::${" + logical_id + "}"}


def _location_template(first, second, role_name, target):
    """Two buckets, one role able to reach both, and a registration of the ``target`` bucket."""
    reach = [_bucket_arn(b) for b in ("First", "Second")]
    reach += [{"Fn::Sub": "arn:${AWS::Partition}:s3:::${" + b + "}/*"} for b in ("First", "Second")]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": first}},
            "Second": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": second}},
            "AccessRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lakeformation.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "location-data", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                        "Resource": reach}]}}],
            }},
            "Location": {"Type": "AWS::LakeFormation::Resource", "Properties": {
                "ResourceArn": _bucket_arn(target),
                "RoleArn": {"Fn::GetAtt": ["AccessRole", "Arn"]},
                "UseServiceLinkedRole": False,
            }},
        },
        "Outputs": {
            "LocationRef": {"Value": {"Ref": "Location"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["AccessRole", "Arn"]}},
        },
    })


def _registrations(lf, wanted):
    """{ResourceArn: RoleArn} for the ``wanted`` ARNs among every ListResources page."""
    found, token = {}, None
    while True:
        page = lf.list_resources(**({"NextToken": token} if token else {}))
        for info in page["ResourceInfoList"]:
            if info["ResourceArn"] in wanted:
                found[info["ResourceArn"]] = info.get("RoleArn")
        token = page.get("NextToken")
        if not token:
            return found


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _cfn_arn(ctx, kind, name):
    """The shape of a CloudFormation ``kind`` ARN (stack, changeSet) named ``name`` in this account."""
    return re.compile(rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                      rf"{kind}/{re.escape(name)}/{_UUID}")


_CHANGE_SET = "sim2real-move-location"


def _change_set(cf, stack_id, template, timeout_s=120.0):
    """Create an UPDATE change set for ``template`` and return it once it is computed."""
    change_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=_CHANGE_SET, ChangeSetType="UPDATE",
        TemplateBody=template, Capabilities=["CAPABILITY_NAMED_IAM"],
    )["Id"]
    deadline = time.monotonic() + timeout_s
    while True:
        described = cf.describe_change_set(ChangeSetName=change_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing ResourceArn on an AWS::LakeFormation::Resource replaces the registration.

    The change set marks it Replacement True; the update registers the new bucket under the same
    role and deregisters the old one, and the stack delete deregisters the new one.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-resource.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    first = ctx.unique_name("sim2real-xsvc-lfmove-a-").lower()
    second = ctx.unique_name("sim2real-xsvc-lfmove-b-").lower()
    role_name = ctx.unique_name("sim2real-xsvc-lfmove-role-")

    stack_name = ctx.unique_name("sim2real-xsvc-lfmove-")
    stack_id = create_stack(ctx, cf, stack_name,
                            _location_template(first, second, role_name, "First"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    assert _cfn_arn(ctx, "stack", stack_name).fullmatch(stack_id), "StackId is not a stack ARN"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    first_arn, second_arn = (f"arn:{partition}:s3:::{b}" for b in (first, second))
    before = stack_outputs(cf, stack_id)
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert (before["LocationRef"], before["RoleArn"]) == (first_arn, role_arn), (
        f"outputs before the move {before!r}"
    )
    listed = until(lambda: _registrations(lf, {first_arn, second_arn}), bool)
    assert listed == {first_arn: role_arn}, f"registered before the move: {listed!r}"
    expect_error(lambda: lf.describe_resource(ResourceArn=second_arn), *_UNREGISTERED)

    plan = _change_set(cf, stack_id, _location_template(first, second, role_name, "Second"))
    assert plan["Status"] == "CREATE_COMPLETE", f"change set {plan.get('StatusReason')!r}"
    assert _cfn_arn(ctx, "changeSet", _CHANGE_SET).fullmatch(plan["ChangeSetId"]), (
        "ChangeSetId is not a change-set ARN"
    )
    changes = {c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"]
               for c in plan["Changes"]}
    assert sorted(changes) == ["Location"], f"the move changes {sorted(changes)!r}"
    move = changes["Location"]
    got = (move["Action"], move["Replacement"], move["PhysicalResourceId"])
    assert got == ("Modify", "True", first_arn), f"Location change {got!r}"
    targets = [(d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"]["RequiresRecreation"])
               for d in move["Details"]]
    assert targets == [("Properties", "ResourceArn", "Always")], f"change details {targets!r}"

    cf.execute_change_set(ChangeSetName=plan["ChangeSetId"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"the move ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Location')!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert after["LocationRef"] == second_arn, f"Ref after the move {after['LocationRef']!r}"
    rows = {(e["ResourceStatus"], e.get("PhysicalResourceId"))
            for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Location"}
    # A replacement lands as an update to the new physical id, then a delete of the old one.
    replaced = {("UPDATE_COMPLETE", second_arn), ("DELETE_COMPLETE", first_arn)}
    assert replaced <= rows, f"Location events {sorted(rows, key=str)!r}"

    # The old location is deregistered and the new one carries the same role.
    until_raises(lambda: lf.describe_resource(ResourceArn=first_arn))
    expect_error(lambda: lf.describe_resource(ResourceArn=first_arn), *_UNREGISTERED)
    info = lf.describe_resource(ResourceArn=second_arn)["ResourceInfo"]
    got = (info.get("RoleArn"), info.get("VerificationStatus"), info.get("HybridAccessEnabled"))
    assert got == (role_arn, "VERIFIED", False), f"the moved registration reads {info!r}"
    listed = until(lambda: _registrations(lf, {first_arn, second_arn}),
                   lambda found: first_arn not in found and bool(found))
    assert listed == {second_arn: role_arn}, f"registered after the move: {listed!r}"

    delete_stack(cf, stack_id)
    expect_error(lambda: lf.describe_resource(ResourceArn=second_arn), *_UNREGISTERED)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
