"""deploy-lambda-unnamed-capacity-provider-instance-requirements-change-replaces-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-unnamed-capacity-provider-instance-requirements-change-replaces-it"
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


def _gone(arn):
    return ("ResourceNotFoundException",
            f"Capacity provider not found: {arn}. Check that the ARN is correct and the "
            "capacity provider exists in this Region.")


def _ec2_arns(*kinds):
    return [{"Fn::Sub": f"arn:${{AWS::Partition}}:ec2:*:*:{k}/*"} for k in kinds]


def _operator_policy():
    """The EC2 actions Lambda Managed Instances documents for a capacity provider operator."""
    managed = {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}
    reads = ["AvailabilityZones", "CapacityReservations", "Instances", "InstanceStatus",
             "InstanceTypeOfferings", "InstanceTypes", "SecurityGroups", "Subnets",
             "VpcEncryptionControls"]
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "LaunchManaged", "Effect": "Allow", "Condition": managed,
         "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": _ec2_arns("instance", "network-interface", "volume")},
        {"Sid": "Describe", "Effect": "Allow", "Resource": "*",
         "Action": [f"ec2:Describe{r}" for r in reads]},
        {"Sid": "PlaceInNetwork", "Effect": "Allow",
         "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": _ec2_arns("subnet", "security-group")},
        {"Sid": "AmazonImages", "Effect": "Allow", "Action": ["ec2:RunInstances"],
         "Resource": _ec2_arns("image"),
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
    ]}


def _template(marker):
    """A private VPC, one subnet and group, an operator role and a provider with no name."""
    label = [{"Key": "sim2real", "Value": marker}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Cpu": {"Type": "String", "AllowedValues": ["x86_64", "arm64"]}},
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC",
                    "Properties": {"CidrBlock": "10.61.0.0/16", "Tags": label}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.61.8.0/24", "Tags": label,
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "Tags": label,
                "GroupDescription": "sim2real capacity provider placement"}},
            "OperatorRole": {"Type": "AWS::IAM::Role", "Properties": {
                "Tags": label,
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": "sts:AssumeRole",
                    "Principal": {"Service": "lambda.amazonaws.com"}}]},
                "Policies": [{"PolicyName": "capacity-operator",
                              "PolicyDocument": _operator_policy()}]}},
            "Provider": {"Type": "AWS::Lambda::CapacityProvider", "Properties": {
                "VpcConfig": {"SubnetIds": [{"Ref": "Subnet"}],
                              "SecurityGroupIds": [{"Ref": "Group"}]},
                "PermissionsConfig": {
                    "CapacityProviderOperatorRoleArn": {"Fn::GetAtt": ["OperatorRole", "Arn"]}},
                "InstanceRequirements": {"Architectures": [{"Ref": "Cpu"}]},
                "Tags": [{"Key": "sim2real-cp", "Value": marker}]}},
        },
        "Outputs": {
            "ProviderRef": {"Value": {"Ref": "Provider"}},
            "ProviderArn": {"Value": {"Fn::GetAtt": ["Provider", "Arn"]}},
            "SubnetId": {"Value": {"Ref": "Subnet"}},
        },
    })


def _cpu(value):
    return [{"ParameterKey": "Cpu", "ParameterValue": value}]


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


def _listed_arns(lam):
    return [p["CapacityProviderArn"]
            for p in paginate(lam, "list_capacity_providers", "CapacityProviders")]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """InstanceRequirements of an AWS::Lambda::CapacityProvider is create-only: changing the
    architecture of a provider without a custom name replaces it with a new arm64 provider under
    a new name and ARN, and Lambda then reports the x86_64 one not found.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-capacityprovider.html
    """
    cf, lam = ctx.client("cloudformation"), ctx.client("lambda")
    stack = ctx.unique_name("sim2real-xsvc-cpir-")
    stack_id = create_stack(ctx, cf, stack, _template(stack), Parameters=_cpu("x86_64"),
                            Capabilities=_CAPS)
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    first = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    want_arn = (f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:capacity-provider:"
                f"{first['ProviderRef']}")
    assert first["ProviderArn"] == want_arn, (
        f"GetAtt Arn {first['ProviderArn']!r}, expected the Ref's ARN {want_arn!r}")

    # Ref against an independent, paginated list, then the provider's own read.
    listed = until(lambda: _listed_arns(lam), lambda arns: want_arn in arns)
    assert listed.count(want_arn) == 1, f"the provider is listed {listed.count(want_arn)} times"
    old = lam.get_capacity_provider(CapacityProviderName=first["ProviderRef"])["CapacityProvider"]
    got = (old["CapacityProviderArn"], old["State"], old["InstanceRequirements"]["Architectures"],
           old["VpcConfig"]["SubnetIds"])
    assert got == (want_arn, "Active", ["x86_64"], [first["SubnetId"]]), (
        f"the first provider reads {got[1:]!r}; ARN matches GetAtt: {got[0] == want_arn}")
    old_tags = lam.list_tags(Resource=want_arn)["Tags"]
    assert old_tags.get("sim2real-cp") == stack, f"provider tags {old_tags!r}"

    planned = _plan_update(cf, stack_id, "sim2real-to-arm64", _cpu("arm64"))
    summary = [(r["LogicalResourceId"], r["Action"], r["Replacement"]) for r in planned]
    assert summary == [("Provider", "Modify", "True")], f"the change set plans {summary!r}"
    causes = sorted((d["Target"]["Name"], d["Target"]["RequiresRecreation"], d["Evaluation"],
                     d["ChangeSource"])
                    for d in planned[0]["Details"] if d["Target"]["Attribute"] == "Properties")
    # One detail for the parameter it references, one for the resolved property value.
    assert causes == [("InstanceRequirements", "Always", "Dynamic", "DirectModification"),
                      ("InstanceRequirements", "Always", "Static", "ParameterReference")], (
        f"recreation causes {causes!r}")

    cf.execute_change_set(StackName=stack_id, ChangeSetName="sim2real-to-arm64")
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"the replacing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    second = stack_outputs(cf, stack_id)
    assert second["ProviderRef"] != first["ProviderRef"], "the replacement kept the old name"
    new_arn = want_arn.rsplit(":", 1)[0] + ":" + second["ProviderRef"]
    assert second["ProviderArn"] == new_arn, (
        f"GetAtt Arn after replacement {second['ProviderArn']!r}, expected {new_arn!r}")
    new = lam.get_capacity_provider(CapacityProviderName=second["ProviderRef"])["CapacityProvider"]
    got = (new["CapacityProviderArn"], new["State"], new["InstanceRequirements"]["Architectures"],
           new["VpcConfig"]["SubnetIds"])
    assert got == (new_arn, "Active", ["arm64"], [first["SubnetId"]]), (
        f"the replacement reads {got[1:]!r}; ARN matches GetAtt: {got[0] == new_arn}")

    # The replaced provider is deleted in the update's cleanup phase.
    until_raises(lambda: lam.get_capacity_provider(CapacityProviderName=first["ProviderRef"]),
                 timeout_s=300.0)
    expect_error(lambda: lam.get_capacity_provider(CapacityProviderName=first["ProviderRef"]),
                 *_gone(want_arn))
    listed = until(lambda: _listed_arns(lam), lambda arns: want_arn not in arns)
    assert new_arn in listed, "the replacement provider is missing from ListCapacityProviders"

    delete_stack(cf, stack_id)
    until_raises(lambda: lam.get_capacity_provider(CapacityProviderName=second["ProviderRef"]),
                 timeout_s=300.0)
    expect_error(lambda: lam.get_capacity_provider(CapacityProviderName=second["ProviderRef"]),
                 *_gone(new_arn))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
