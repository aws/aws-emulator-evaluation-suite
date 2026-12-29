"""deploy-launch-template-ssm-dynamic-reference-ending-in-backslash-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-launch-template-ssm-dynamic-reference-ending-in-backslash-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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

    Grade the error afterwards with _refusal; a success past the deadline fails.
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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _template(lt_name, image_ref):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Template": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": lt_name,
                "LaunchTemplateData": {"ImageId": image_ref, "InstanceType": "t3.micro"},
            }},
        },
        "Outputs": {"TemplateId": {"Value": {"Ref": "Template"}}},
    })


def _own_templates(ec2, lt_name):
    found = paginate(ec2, "describe_launch_templates", "LaunchTemplates",
                     Filters=[{"Name": "launch-template-name", "Values": [lt_name]}])
    return [t["LaunchTemplateId"] for t in found]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SSM dynamic reference ending in a backslash is refused at CreateStack with ValidationError
    and no stack or launch template exists; without the backslash it resolves into the ImageId.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/dynamic-references.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    good_stack = ctx.unique_name("sim2real-xsvc-cfndr-good-")
    good_lt = ctx.unique_name("sim2real-xsvc-cfndr-lt-good-")
    bad_stack = ctx.unique_name("sim2real-xsvc-cfndr-bad-")
    bad_lt = ctx.unique_name("sim2real-xsvc-cfndr-lt-bad-")

    # Positive control: the same reference without the trailing backslash resolves.
    resolving = "{{resolve:ssm:%s}}" % _AMI_PARAMETER
    stack_id = create_stack(ctx, cf, good_stack, _template(good_lt, resolving))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert image_id.startswith("ami-"), f"public AMI parameter holds {image_id!r}"
    out = stack_outputs(cf, stack_id)
    listed = until(lambda: _own_templates(ec2, good_lt), bool)
    assert listed == [out["TemplateId"]], f"listed {listed!r}, Ref {out['TemplateId']!r}"
    versions = paginate(ec2, "describe_launch_template_versions", "LaunchTemplateVersions",
                        LaunchTemplateId=listed[0])
    data = [(v["VersionNumber"], v["LaunchTemplateData"].get("ImageId")) for v in versions]
    assert data == [(1, image_id)], f"control launch template versions {data!r}, want {image_id!r}"

    # The one break: a trailing backslash before the closing braces.
    broken = "{{resolve:ssm:%s\\}}" % _AMI_PARAMETER
    got = _refusal(lambda: create_stack(ctx, cf, bad_stack, _template(bad_lt, broken)))
    assert got == (
        "ValidationError", f"Incorrect format is used in the following SSM reference: [{broken}]"
    ), f"the trailing backslash answered {got!r}"
    got = _refusal(lambda: cf.describe_stacks(StackName=bad_stack))
    assert got == ("ValidationError", f"Stack with id {bad_stack} does not exist"), (
        f"after the refused create DescribeStacks answered {got!r}"
    )
    assert _own_templates(ec2, bad_lt) == [], "the refused stack left a launch template behind"

    delete_stack(cf, stack_id)
    lt_id = listed[0]
    until_raises(lambda: ec2.describe_launch_templates(LaunchTemplateIds=[lt_id]))
    got = _refusal(lambda: ec2.describe_launch_templates(LaunchTemplateIds=[lt_id]))
    assert got == (
        "InvalidLaunchTemplateId.NotFound",
        "At least one of the launch templates specified in the request does not exist.",
    ), f"after the stack delete DescribeLaunchTemplates answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
