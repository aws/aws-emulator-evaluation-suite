"""deploy-named-cluster-networking-change-rejected-while-node-group-rename-replaces-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-named-cluster-networking-change-rejected-while-node-group-rename-replaces-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "pcs"]

_VPC_CIDR = "10.63.0.0/16"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {
        "ClusterName": {"Type": "String"},
        "GroupName": {"Type": "String"},
        "ProfileArn": {"Type": "String"},
        "ClusterSubnet": {"Type": "String", "AllowedValues": ["first", "second"]},
        "Marker": {"Type": "String"},
    },
    "Conditions": {"OnSecond": {"Fn::Equals": [{"Ref": "ClusterSubnet"}, "second"]}},
    "Resources": {
        "Vpc": {
            "Type": "AWS::EC2::VPC",
            "Properties": {"CidrBlock": _VPC_CIDR, "Tags": [{"Key": "sim2real", "Value": {"Ref": "Marker"}}]},
        },
        "SubnetOne": {
            "Type": "AWS::EC2::Subnet",
            "Properties": {
                "VpcId": {"Ref": "Vpc"},
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
                "CidrBlock": {"Fn::Select": [0, {"Fn::Cidr": [{"Fn::GetAtt": ["Vpc", "CidrBlock"]}, 2, 8]}]},
                "Tags": [{"Key": "sim2real", "Value": {"Ref": "Marker"}}],
            },
        },
        "SubnetTwo": {
            "Type": "AWS::EC2::Subnet",
            "Properties": {
                "VpcId": {"Ref": "Vpc"},
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
                "CidrBlock": {"Fn::Select": [1, {"Fn::Cidr": [{"Fn::GetAtt": ["Vpc", "CidrBlock"]}, 2, 8]}]},
                "Tags": [{"Key": "sim2real", "Value": {"Ref": "Marker"}}],
            },
        },
        "Cluster": {
            "Type": "AWS::PCS::Cluster",
            "Properties": {
                "Name": {"Ref": "ClusterName"},
                "Scheduler": {"Type": "SLURM", "Version": "25.05"},
                "Size": "SMALL",
                "Networking": {
                    "SubnetIds": [{"Fn::If": ["OnSecond", {"Ref": "SubnetTwo"}, {"Ref": "SubnetOne"}]}],
                    "SecurityGroupIds": [{"Fn::GetAtt": ["Vpc", "DefaultSecurityGroup"]}],
                },
                "Tags": {"sim2real": {"Ref": "Marker"}},
            },
        },
        "NodeTemplate": {
            "Type": "AWS::EC2::LaunchTemplate",
            "Properties": {
                "LaunchTemplateData": {
                    "ImageId": "{{resolve:ssm:" + _AMI_PARAM + "}}",
                    "NetworkInterfaces": [
                        {"DeviceIndex": 0, "Groups": [{"Fn::GetAtt": ["Vpc", "DefaultSecurityGroup"]}]}
                    ],
                },
            },
        },
        "Group": {
            "Type": "AWS::PCS::ComputeNodeGroup",
            "Properties": {
                "Name": {"Ref": "GroupName"},
                "ClusterId": {"Fn::GetAtt": ["Cluster", "Id"]},
                "SubnetIds": [{"Ref": "SubnetOne"}],
                "CustomLaunchTemplate": {
                    "TemplateId": {"Ref": "NodeTemplate"},
                    "Version": {"Fn::GetAtt": ["NodeTemplate", "LatestVersionNumber"]},
                },
                "IamInstanceProfileArn": {"Ref": "ProfileArn"},
                "ScalingConfiguration": {"MinInstanceCount": 0, "MaxInstanceCount": 0},
                "InstanceConfigs": [{"InstanceType": "c5.large"}],
                "Tags": {"sim2real": {"Ref": "Marker"}},
            },
        },
    },
    "Outputs": {
        "ClusterId": {"Value": {"Fn::GetAtt": ["Cluster", "Id"]}},
        "GroupId": {"Value": {"Fn::GetAtt": ["Group", "Id"]}},
        "FirstSubnet": {"Value": {"Ref": "SubnetOne"}},
        "SecondSubnet": {"Value": {"Ref": "SubnetTwo"}},
    },
}


def _budget(ctx, want: float) -> float:
    """``want`` seconds, held under the runner's remaining time when it reports one."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(30.0, min(want, left - 90.0))


def _until(read, ok, label: str, budget_s: float):
    """Read until ``ok(value)``, backing off from 2 s to 20 s; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _gone_ok(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _stack(cfn, name: str) -> dict:
    return cfn.describe_stacks(StackName=name)["Stacks"][0]


def _settled_stack(ctx, cfn, name: str, budget_s: float) -> dict:
    return _until(lambda: _stack(cfn, name), lambda s: not s["StackStatus"].endswith("_IN_PROGRESS")
                  and s["StackStatus"] != "REVIEW_IN_PROGRESS", f"stack {name} settling", _budget(ctx, budget_s))


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs") or []}


def _remove_stack(cfn, name: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE, so the instance profile outlives the node group."""
    stack_id = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
    cfn.delete_stack(StackName=stack_id)
    final = _until(lambda: _stack(cfn, stack_id), lambda s: not s["StackStatus"].endswith("_IN_PROGRESS"),
                   "stack deletion", 1500.0)
    if final["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion ended {final['StackStatus']!r}")


def _profile(ctx) -> str:
    """An instance profile under /aws-pcs/ whose role may register compute nodes with PCS."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-pcsnode")[:60]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, Path="/aws-pcs/", AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "pcs:RegisterComputeNodeGroupInstance", "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="node-register", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="node-register"),
                            "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Path="/aws-pcs/",
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                            "NoSuchEntity"))
    return arn


def _change(ctx, cfn, stack: str, params: dict) -> tuple[str, list]:
    """Create an UPDATE change set for ``params``; return its id and its resource changes."""
    made = cfn.create_change_set(
        StackName=stack, ChangeSetName=ctx.unique_name("sim2real-cs").replace("_", "-"),
        ChangeSetType="UPDATE", UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
    )
    cs_id = made["Id"]
    ready = _until(lambda: cfn.describe_change_set(ChangeSetName=cs_id),
                   lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), "change set creation",
                   _budget(ctx, 300.0))
    assert ready["Status"] == "CREATE_COMPLETE", f"change set ended {ready['Status']!r}"
    return cs_id, [c["ResourceChange"] for c in ready["Changes"]]


def _pcs_group(pcs, cluster_id: str, group_id: str):
    try:
        return pcs.get_compute_node_group(clusterIdentifier=cluster_id, computeNodeGroupIdentifier=group_id)[
            "computeNodeGroup"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:rejection", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudFormation replaces an AWS::PCS::ComputeNodeGroup whose create-only Name changes, and refuses a
    Networking change on a custom-named AWS::PCS::Cluster: PCS refuses the replacement because a cluster of that
    name already exists, and the cluster stays on its first subnet.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pcs-cluster.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pcs-computenodegroup.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-update-behaviors.html
    """
    cfn = ctx.client("cloudformation")
    pcs = ctx.client("pcs")
    profile_arn = _profile(ctx)
    stack = ctx.unique_name("sim2real-xsvc-pcs").replace("_", "-")
    cluster_name = ctx.unique_name("sim2real-xsvc-cl").replace("_", "-")[:40]
    first_group = ctx.unique_name("sim2real-nga").replace("_", "-")[:25]
    second_group = ctx.unique_name("sim2real-ngb").replace("_", "-")[:25]
    base = {"ClusterName": cluster_name, "ProfileArn": profile_arn, "Marker": CHECK}

    # IAM reports no point at which a new instance profile becomes visible to other services.
    time.sleep(10)  # fixed-wait: IAM propagation has no observable condition to poll
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(_TEMPLATE),
        Parameters=[{"ParameterKey": k, "ParameterValue": v}
                    for k, v in {**base, "GroupName": first_group, "ClusterSubnet": "first"}.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(lambda: _remove_stack(cfn, stack), "ValidationError"))
    created = _settled_stack(ctx, cfn, stack, 1500.0)
    assert created["StackStatus"] == "CREATE_COMPLETE", f"stack create ended {created['StackStatus']!r}"
    out = _outputs(created)
    cluster_id, old_group = out["ClusterId"], out["GroupId"]
    assert cluster_id.startswith("pcs_") and cluster_id[4:].isalnum(), f"cluster id had shape {cluster_id!r}"
    assert old_group.startswith("pcs_") and old_group[4:].isalnum(), f"node group id had shape {old_group!r}"
    live = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    assert live["name"] == cluster_name and live["status"] == "ACTIVE", (
        f"PCS shows the cluster as name {live['name']!r} status {live['status']!r}"
    )
    assert live["networking"]["subnetIds"] == [out["FirstSubnet"]], "the cluster is not on the first subnet"

    cs_id, changes = _change(ctx, cfn, stack, {**base, "GroupName": second_group, "ClusterSubnet": "first"})
    by_id = {c["LogicalResourceId"]: c for c in changes}
    # A launch template resolving an SSM parameter is re-evaluated on every update, so it lists too.
    assert "Group" in by_id and "Cluster" not in by_id, f"a node group rename planned changes to {sorted(by_id)!r}"
    assert (by_id["Group"]["Action"], by_id["Group"]["Replacement"]) == ("Modify", "True"), (
        f"the rename was planned as {by_id['Group']['Action']!r} with Replacement {by_id['Group']['Replacement']!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    renamed = _settled_stack(ctx, cfn, stack, 1200.0)
    assert renamed["StackStatus"] == "UPDATE_COMPLETE", f"the rename update ended {renamed['StackStatus']!r}"
    new_group = _outputs(renamed)["GroupId"]
    assert new_group != old_group, "the renamed node group kept its id, so it was not replaced"
    fresh = pcs.get_compute_node_group(clusterIdentifier=cluster_id, computeNodeGroupIdentifier=new_group)[
        "computeNodeGroup"
    ]
    assert (fresh["name"], fresh["status"]) == (second_group, "ACTIVE"), (
        f"the replacement node group reads as {fresh['name']!r} {fresh['status']!r}"
    )
    stale = _until(lambda: _pcs_group(pcs, cluster_id, old_group), lambda g: g is None or g["status"] == "DELETED",
                   "the replaced node group going away", _budget(ctx, 600.0))
    assert stale is None or stale["status"] == "DELETED", f"the replaced node group reads {stale!r}"

    cs_id, changes = _change(ctx, cfn, stack, {**base, "GroupName": second_group, "ClusterSubnet": "second"})
    by_id = {c["LogicalResourceId"]: c for c in changes}
    cluster_change = by_id.get("Cluster")
    assert cluster_change is not None, f"a Networking change planned changes only to {sorted(by_id)!r}"
    assert (cluster_change["Action"], cluster_change["Replacement"]) == ("Modify", "True"), (
        f"the Networking change was planned as {cluster_change['Action']!r} with Replacement "
        f"{cluster_change['Replacement']!r}"
    )
    recreate = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation") for d in cluster_change["Details"]
                if d["Target"].get("Attribute") == "Properties"}
    assert recreate.get("Networking") == "Always", f"the plan's property details were {recreate!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    refused = _settled_stack(ctx, cfn, stack, 1200.0)
    assert refused["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"the Networking update on a named cluster ended {refused['StackStatus']!r}"
    )
    events = [e for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack)
              for e in page["StackEvents"] if e["LogicalResourceId"] == "Cluster"]
    failed = [e for e in events if e["ResourceStatus"] == "UPDATE_FAILED"]
    assert failed, f"no UPDATE_FAILED event for the cluster; statuses {[e['ResourceStatus'] for e in events]!r}"
    # Events list newest first, so the last UPDATE_FAILED is the refusal itself.
    reason = failed[-1].get("ResourceStatusReason") or ""
    # The reason wraps the PCS refusal; its request id and SDK attempt suffix are masked out.
    masked = re.sub(r"\(Service: Pcs, Status Code: (\d+), Request ID: [0-9a-f-]+\).*", r"(PCS \1)", reason)
    assert masked == "A cluster with the name you specified already exists. (PCS 400)", (
        f"the cluster's UPDATE_FAILED reason, request id masked, was {masked!r}"
    )
    assert _outputs(refused)["ClusterId"] == cluster_id, "the refused update changed the cluster's id"
    kept = pcs.get_cluster(clusterIdentifier=cluster_id)["cluster"]
    assert kept["status"] == "ACTIVE" and kept["networking"]["subnetIds"] == [out["FirstSubnet"]], (
        f"after the refused update PCS shows status {kept['status']!r}, on the first subnet: "
        f"{kept['networking']['subnetIds'] == [out['FirstSubnet']]}"
    )
    listed = {c["id"] for page in pcs.get_paginator("list_clusters").paginate() for c in page["clusters"]}
    assert cluster_id in listed, "the cluster left ListClusters after the refused update"

    _remove_stack(cfn, stack)
    try:
        pcs.get_cluster(clusterIdentifier=cluster_id)
        raise AssertionError("the cluster is still readable after its stack was deleted")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("ResourceNotFoundException", "AWS PCS couldn't find the cluster you specified."), (
        f"reading the deleted stack's cluster gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
