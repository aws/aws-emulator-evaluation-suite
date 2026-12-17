"""deploy-lambda-capacity-provider-max-vcpu-change-updates-the-same-provider-in-place."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-capacity-provider-max-vcpu-change-updates-the-same-provider-in-place"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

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

_CAPS = ["CAPABILITY_IAM"]
# Lambda refuses a ceiling below a minimum it computes from current usage; a provider no
# function uses launches no instance, so both ceilings sit far above that minimum.
_FIRST, _RAISED = 100, 160


def _absent(arn):
    return ("ResourceNotFoundException",
            f"Capacity provider not found: {arn}. Check that the ARN is correct and the "
            "capacity provider exists in this Region.")


def _operator_statements():
    """EC2 permissions the Lambda guide lists for a capacity provider's operator role."""
    def ec2(*kinds):
        return [{"Fn::Sub": "arn:${AWS::Partition}:ec2:*:*:" + k + "/*"} for k in kinds]

    return [
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags",
                                       "ec2:AttachNetworkInterface"],
         "Resource": ec2("instance", "network-interface", "volume"),
         "Condition": {"StringEquals": {
             "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:Describe" + noun for noun in (
                "AvailabilityZones", "CapacityReservations", "Instances", "InstanceStatus",
                "InstanceTypeOfferings", "InstanceTypes", "SecurityGroups", "Subnets",
                "VpcEncryptionControls")]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": ec2("subnet", "security-group")},
        {"Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": ec2("image"),
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
    ]


def _stack_body(provider_name):
    """Network, operator role and one named provider whose vCPU ceiling is the Ceiling input."""
    marker = [{"Key": "sim2real", "Value": provider_name}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Ceiling": {"Type": "Number"}},
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.76.0.0/16", "Tags": marker}},
            "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.76.4.0/24", "Tags": marker,
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "VpcId": {"Ref": "Net"}, "Tags": marker,
                "GroupDescription": "sim2real provider ceiling update"}},
            "Runner": {"Type": "AWS::IAM::Role", "Properties": {
                "Tags": marker,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "operate-capacity", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": _operator_statements()}}]}},
            "Provider": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "CapacityProviderName": provider_name,
                "VpcConfig": {"SubnetIds": [{"Ref": "Lan"}],
                              "SecurityGroupIds": [{"Ref": "Guard"}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": ["Runner", "Arn"]}},
                "InstanceRequirements": {"Architectures": ["x86_64"]},
                "CapacityProviderScalingConfig": {"MaxVCpuCount": {"Ref": "Ceiling"}}}},
        },
        "Outputs": {"Arn": {"Value": {"Fn::GetAtt": ["Provider", "Arn"]}}},
    })


def _ceiling(value):
    return [{"ParameterKey": "Ceiling", "ParameterValue": str(value)}]


def _scaling(lam, name):
    cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
    ceiling = cp["CapacityProviderScalingConfig"]["MaxVCpuCount"]
    return cp["CapacityProviderArn"], cp["State"], ceiling


def _provider_arn(stack_id, region, account, name):
    return f"arn:{stack_id.split(':')[1]}:lambda:{region}:{account}:capacity-provider:{name}"


def _listed(lam):
    return [p["CapacityProviderArn"]
            for p in paginate(lam, "list_capacity_providers", "CapacityProviders")]



def _plan_update(cf, stack_id, plan, params, timeout_s=180.0):
    """The ResourceChange rows CloudFormation plans for ``params`` on the previous template."""
    cf.create_change_set(StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
                         UsePreviousTemplate=True, Parameters=params, Capabilities=_CAPS)
    desc = until(lambda: cf.describe_change_set(StackName=stack_id, ChangeSetName=plan),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s)
    assert desc["Status"] == "CREATE_COMPLETE", f"change set ended {desc['Status']!r}"
    rows = list(desc["Changes"])
    while desc.get("NextToken"):
        desc = cf.describe_change_set(StackName=stack_id, ChangeSetName=plan,
                                      NextToken=desc["NextToken"])
        rows.extend(desc["Changes"])
    return [r["ResourceChange"] for r in rows]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CapacityProviderScalingConfig of AWS::Lambda::CapacityProvider updates with no interruption:
    raising MaxVCpuCount from 100 to 160 keeps the provider's ARN, and Lambda then reports 160.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cf, lam = ctx.client("cloudformation"), ctx.client("lambda")
    name = ctx.unique_name("sim2real-xsvc-cpmv-")
    stack_id = create_stack(ctx, cf, name, _stack_body(name), Parameters=_ceiling(_FIRST),
                            Capabilities=_CAPS)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    arn = _provider_arn(stack_id, ctx.region, ctx.account, name)
    assert stack_outputs(cf, stack_id)["Arn"] == arn, "GetAtt Arn is not the provider's ARN"
    seen = until(lambda: _listed(lam), lambda arns: arn in arns)
    assert seen.count(arn) == 1, f"the provider is listed {seen.count(arn)} times"
    assert _scaling(lam, name) == (arn, "Active", _FIRST), (
        f"the provider reads {_scaling(lam, name)[1:]!r}, expected Active, {_FIRST}")

    planned = _plan_update(cf, stack_id, "sim2real-ceiling-raised", _ceiling(_RAISED))
    summary = [(r["LogicalResourceId"], r["Action"], r["Replacement"]) for r in planned]
    assert summary == [("Provider", "Modify", "False")], f"the change set plans {summary!r}"
    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-ceiling-raised")
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the in-place update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")

    # The same provider (same ARN, still listed once) now carries the new ceiling.
    after = until(lambda: _scaling(lam, name), lambda got: got[2] != _FIRST)
    assert after == (arn, "Active", _RAISED), (
        f"after the update the provider reads {after[1:]!r}; same ARN: {after[0] == arn}")
    assert stack_outputs(cf, stack_id)["Arn"] == arn, "the update changed GetAtt Arn"
    assert _listed(lam).count(arn) == 1, "the updated provider is not listed exactly once"

    delete_stack(cf, stack_id)
    until_raises(lambda: lam.get_capacity_provider(CapacityProviderName=name), timeout_s=300.0)
    expect_error(lambda: lam.get_capacity_provider(CapacityProviderName=name), *_absent(arn))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
