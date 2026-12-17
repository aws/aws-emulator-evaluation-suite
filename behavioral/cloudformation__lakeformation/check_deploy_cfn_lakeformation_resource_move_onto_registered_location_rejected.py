"""deploy-cfn-lakeformation-resource-move-onto-registered-location-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-resource-move-onto-registered-location-rejected"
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


_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def _arn_of(logical_id):
    return {"Fn::Sub": "arn:${AWS::Partition}:s3:::${" + logical_id + "}"}


def _template(source, spare, role_name, registered):
    """Buckets ``Source`` and ``Spare``, a role for both, and ``registered`` as the location."""
    paths = [_arn_of(b) for b in ("Source", "Spare")]
    paths += [{"Fn::Sub": "arn:${AWS::Partition}:s3:::${" + b + "}/*"} for b in ("Source", "Spare")]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Source": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": source}},
            "Spare": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": spare}},
            "DataRole": {"Type": "AWS::IAM::Role", "Properties": {
                "RoleName": role_name,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lakeformation.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "bucket-data", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": paths}]}}],
            }},
            "DataLocation": {"Type": "AWS::LakeFormation::Resource", "Properties": {
                "ResourceArn": _arn_of(registered),
                "RoleArn": {"Fn::GetAtt": ["DataRole", "Arn"]},
                "UseServiceLinkedRole": False,
            }},
        },
        "Outputs": {"DataLocationRef": {"Value": {"Ref": "DataLocation"}}},
    })


def _role_of(lf, arn):
    """The RoleArn Lake Formation holds for registered location ``arn``."""
    return lf.describe_resource(ResourceArn=arn)["ResourceInfo"].get("RoleArn")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an AWS::LakeFormation::Resource onto an already registered bucket is rejected.

    The replacement fails AlreadyExists and the stack rolls back keeping the original registration;
    once the other registration is removed, the identical update moves the location.
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    source = ctx.unique_name("sim2real-xsvc-lftaken-src-").lower()
    spare = ctx.unique_name("sim2real-xsvc-lftaken-spare-").lower()
    role_name = ctx.unique_name("sim2real-xsvc-lftaken-role-")

    stack_name = ctx.unique_name("sim2real-xsvc-lftaken-")
    stack_id = create_stack(ctx, cf, stack_name, _template(source, spare, role_name, "Source"),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    stack_arn = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
                 rf"stack/{re.escape(stack_name)}/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}")
    assert re.fullmatch(stack_arn, stack_id), "StackId is not a stack ARN"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    source_arn, spare_arn = (f"arn:{partition}:s3:::{b}" for b in (source, spare))
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    assert _role_of(lf, source_arn) == role_arn, "the stack's location is not registered"

    # The spare bucket is registered directly first; its cleanup runs only while it is ours.
    held = {"direct": True}
    lf.register_resource(ResourceArn=spare_arn, RoleArn=role_arn)
    ctx.on_cleanup(lambda: held["direct"] and lf.deregister_resource(ResourceArn=spare_arn))
    assert _role_of(lf, spare_arn) == role_arn, "the direct registration did not land"

    moved = _template(source, spare, role_name, "Spare")
    cf.update_stack(StackName=stack_id, TemplateBody=moved, Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the colliding move ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "DataLocation", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, source, spare, role_name)
    taken = ("Resource is already registered (Service: LakeFormation, Status Code: 400, "
             "Request ID: <id>) (SDK Attempt Count: <n>)", "AlreadyExists")
    assert got == taken, f"the colliding move failed with {got!r}"

    # Nothing moved: the stack still names the source, which keeps its registration and role.
    ref = stack_outputs(cf, stack_id)["DataLocationRef"]
    assert ref == source_arn, f"Ref after the rollback {ref!r}"
    roles = (_role_of(lf, source_arn), _role_of(lf, spare_arn))
    assert roles == (role_arn, role_arn), f"registrations after the rollback {roles!r}"

    # Restore: remove the direct registration, and the identical update now moves the location.
    lf.deregister_resource(ResourceArn=spare_arn)
    held["direct"] = False
    until_raises(lambda: lf.describe_resource(ResourceArn=spare_arn))
    cf.update_stack(StackName=stack_id, TemplateBody=moved, Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"the move ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'DataLocation')!r}"
    )
    ref = stack_outputs(cf, stack_id)["DataLocationRef"]
    assert ref == spare_arn, f"Ref after the move {ref!r}"
    assert _role_of(lf, spare_arn) == role_arn, "the moved location lost its role"
    until_raises(lambda: lf.describe_resource(ResourceArn=source_arn))
    expect_error(lambda: lf.describe_resource(ResourceArn=source_arn), *_UNREGISTERED)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
