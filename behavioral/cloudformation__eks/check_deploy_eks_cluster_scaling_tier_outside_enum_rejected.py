"""deploy-eks-cluster-scaling-tier-outside-enum-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-eks-cluster-scaling-tier-outside-enum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "eks"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the templates, then run(). ----

#: An EKS control plane takes about ten minutes to create and several to delete.
_CLUSTER_WAIT_S = 1500.0
_ENUM_REFUSAL = "tier-3xl is not a valid enum value."
_TIER_PATH = "/Resources/Cluster/Properties/ControlPlaneScalingConfig/Tier"


def _two_zones(ec2):
    """Two available zone names of this Region, in name order."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"an EKS cluster needs subnets in two zones; available: {zones!r}"
    return zones[:2]


def _network_template(zones):
    """A private VPC with one subnet per zone and the cluster's service role."""
    def subnet(cidr, zone):
        return {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": cidr, "AvailabilityZone": zone}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.84.0.0/16"}},
            "SubnetA": subnet("10.84.0.0/24", zones[0]),
            "SubnetB": subnet("10.84.1.0/24", zones[1]),
            "ClusterRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                    "Action": ["sts:AssumeRole", "sts:TagSession"]}]},
                "ManagedPolicyArns": [
                    {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/AmazonEKSClusterPolicy"}],
            }},
        },
        "Outputs": {
            "SubnetA": {"Value": {"Ref": "SubnetA"}},
            "SubnetB": {"Value": {"Ref": "SubnetB"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["ClusterRole", "Arn"]}},
        },
    })


def _cluster_template(name, tier, net):
    """One private-endpoint cluster on the network stack's subnets, at the given scaling tier."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Cluster": {"Type": "AWS::EKS::Cluster", "Properties": {
            "Name": name,
            "RoleArn": net["RoleArn"],
            "ResourcesVpcConfig": {
                "SubnetIds": [net["SubnetA"], net["SubnetB"]],
                "EndpointPublicAccess": False,
                "EndpointPrivateAccess": True,
            },
            "AccessConfig": {"AuthenticationMode": "API"},
            "UpgradePolicy": {"SupportType": "STANDARD"},
            "ControlPlaneScalingConfig": {"Tier": tier},
            "Tags": [{"Key": "sim2real-tier", "Value": tier}],
        }}},
        "Outputs": {
            "Name": {"Value": {"Ref": "Cluster"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Cluster", "Arn"]}},
        },
    })


def _bound(ctx, own_s):
    """``own_s`` bounded by the check's remaining budget, keeping room for the stack deletes."""
    left = ctx.time_left()
    return own_s if left is None else max(60.0, min(own_s, left - 600.0))


def _no_cluster(name):
    return ("ResourceNotFoundException", f"No cluster found for name: {name}.")


def _listed(eks, name):
    return [c for c in paginate(eks, "list_clusters", "clusters") if c == name]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy", "plane:control")
def run(ctx) -> None:
    """A cluster template whose control plane scaling tier is outside the enum fails validation and
    creates no cluster; the same template at tier standard creates a cluster EKS reports at standard.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-eks-cluster.html
    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_ControlPlaneScalingConfig.html
    """
    cf = ctx.client("cloudformation")
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")

    net_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ekstier-net-"),
                          _network_template(_two_zones(ec2)), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, net_id)
    assert status == "CREATE_COMPLETE", (
        f"network stack ended {status!r}: {decisive_rows(stack_events(cf, net_id))!r}"
    )
    net = stack_outputs(cf, net_id)

    # The one thing broken: a scaling tier the resource schema does not list.
    bad_name = ctx.unique_name("sim2real-xsvc-ekstier-bad-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ekstier-badstack-"),
                          _cluster_template(bad_name, "tier-3xl", net))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"out-of-enum tier stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert len(rows) == 1, f"the out-of-enum tier yields one validation error, got {rows!r}"
    *fields, reason, path = rows[0]
    want = ["Cluster", "PROPERTY_VALIDATION", "FAILED", "FAIL"]
    assert (fields, path) == (want, _TIER_PATH), (
        f"validation of the out-of-enum tier: expected {want!r} at the Tier path, got {rows[0]!r}"
    )
    # The reason names the refused value as outside the enum and lists the legal tier standard.
    assert reason.startswith(_ENUM_REFUSAL) and "standard" in reason, (
        f"reason must start {_ENUM_REFUSAL!r} and list standard: {reason!r}"
    )
    provisioned = paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=bad_id)
    assert provisioned == [], f"a stack refused in validation provisions nothing: {provisioned!r}"
    expect_error(lambda: eks.describe_cluster(name=bad_name), *_no_cluster(bad_name))

    # Positive control: the identical template at tier standard.
    name = ctx.unique_name("sim2real-xsvc-ekstier-ok-")
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ekstier-okstack-"),
                           _cluster_template(name, "standard", net))
    status = wait_stack(cf, good_id, timeout_s=_bound(ctx, _CLUSTER_WAIT_S))
    assert status == "CREATE_COMPLETE", (
        f"standard tier stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    out = stack_outputs(cf, good_id)
    partition = good_id.split(":")[1]
    arn = f"arn:{partition}:eks:{ctx.region}:{ctx.account}:cluster/{name}"
    assert (out["Name"], out["Arn"]) == (name, arn), f"Ref and GetAtt Arn: {out!r}, expected {arn!r}"
    assert _listed(eks, name) == [name], f"ListClusters does not list the stack's cluster {name!r}"

    cluster = eks.describe_cluster(name=name)["cluster"]
    vpc = cluster["resourcesVpcConfig"]
    got = {
        "arn": cluster["arn"],
        "status": cluster["status"],
        "controlPlaneScalingConfig": cluster.get("controlPlaneScalingConfig"),
        "roleArn": cluster["roleArn"],
        "subnetIds": sorted(vpc["subnetIds"]),
        "endpointPublicAccess": vpc["endpointPublicAccess"],
        "endpointPrivateAccess": vpc["endpointPrivateAccess"],
        "authenticationMode": cluster["accessConfig"]["authenticationMode"],
        "supportType": cluster["upgradePolicy"]["supportType"],
        "tier tag": cluster.get("tags", {}).get("sim2real-tier"),
    }
    want_cluster = {
        "arn": arn,
        "status": "ACTIVE",
        "controlPlaneScalingConfig": {"tier": "standard"},
        "roleArn": net["RoleArn"],
        "subnetIds": sorted([net["SubnetA"], net["SubnetB"]]),
        "endpointPublicAccess": False,
        "endpointPrivateAccess": True,
        "authenticationMode": "API",
        "supportType": "STANDARD",
        "tier tag": "standard",
    }
    assert got == want_cluster, f"DescribeCluster: expected {want_cluster!r}, got {got!r}"

    # Deleting the stack deletes the cluster; the network goes only once the cluster is gone.
    cf.delete_stack(StackName=good_id)
    status = wait_stack(cf, good_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        timeout_s=_bound(ctx, _CLUSTER_WAIT_S))
    assert status == "DELETE_COMPLETE", f"standard tier stack delete ended {status!r}"
    expect_error(lambda: eks.describe_cluster(name=name), *_no_cluster(name))
    assert _listed(eks, name) == [], f"ListClusters still lists the deleted cluster {name!r}"
    delete_stack(cf, bad_id)
    delete_stack(cf, net_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
