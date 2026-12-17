"""nodegroup-launch-template-user-data-carries-eks-node-labels."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodegroup-launch-template-user-data-carries-eks-node-labels"
GROUP = "nodegroup"
SERVICES = ["ec2", "eks"]

_TEMPLATE_ID = re.compile(r"^lt-[0-9a-f]{17}$")
_IMAGE_ID = re.compile(r"^ami-[0-9a-f]{8,17}$")
_LABEL = re.compile(r"eks\.amazonaws\.com/([A-Za-z\-]+)=([A-Za-z0-9_.\-]+)")
_EKS_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_NODE_POLICIES = ("AmazonEKSWorkerNodePolicy", "AmazonEC2ContainerRegistryReadOnly",
                  "AmazonEKS_CNI_Policy")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template_gone(ec2, template_id: str, budget_s: float) -> tuple[str, str]:
    """The refusal DescribeLaunchTemplates gives ``template_id`` once EKS has removed it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            ec2.describe_launch_templates(LaunchTemplateIds=[template_id])
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidLaunchTemplateId.NotFound":
                return err["Code"], err.get("Message", "")
            raise
        assert time.monotonic() < deadline, (
            f"a template EKS made was still readable {budget_s:.0f}s after its node group went"
        )
        time.sleep(delay)  # backoff: EKS removes the template it made after the group is gone
        delay = min(delay * 1.5, 15.0)


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _role(ctx, iam, prefix: str, trust: dict, policies: tuple) -> str:
    """A role trusting one service with the named AWS managed policies attached."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop() -> None:
        for policy in policies:
            _teardown(lambda p=policy: iam.detach_role_policy(
                RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{p}"),
                "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(_drop)
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole returned an ARN of unexpected shape"
    )
    for policy in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    return arn


def _create_cluster(eks, kwargs: dict) -> None:
    """CreateCluster, retrying only while the new role is not yet assumable by EKS."""
    for attempt in range(10):
        try:
            eks.create_cluster(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _wait_cluster(ctx, eks, name: str) -> None:
    deadline = time.monotonic() + min(1300.0, _left(ctx, 1500.0) - 400.0)
    delay = 2.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return
        assert status == "CREATING", f"cluster status became {status!r} while creating"
        assert time.monotonic() < deadline, f"cluster still {status!r} at its deadline"
        time.sleep(delay)  # backoff: a cluster takes about ten minutes to create
        delay = min(delay * 1.5, 15.0)


def _wait_nodegroup(ctx, eks, cluster: str, ng: str) -> dict:
    deadline = time.monotonic() + min(900.0, _left(ctx, 1200.0) - 300.0)
    delay = 2.0
    while True:
        group = eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng)["nodegroup"]
        if group["status"] == "ACTIVE":
            return group
        assert group["status"] == "CREATING", (
            f"node group {ng} status became {group['status']!r}: {group.get('health')!r}"
        )
        assert time.monotonic() < deadline, f"node group {ng} still CREATING at its deadline"
        time.sleep(delay)  # backoff: a node group takes minutes to create
        delay = min(delay * 1.5, 15.0)


def _delete_nodegroup(eks, cluster: str, ng: str, budget_s: float) -> None:
    """Delete a node group and wait until DescribeNodegroup no longer finds it."""
    try:
        eks.delete_nodegroup(clusterName=cluster, nodegroupName=ng)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            eks.describe_nodegroup(clusterName=cluster, nodegroupName=ng)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"node group {ng} still present after {budget_s}s")
        time.sleep(delay)  # backoff: node group deletion takes minutes
        delay = min(delay * 1.5, 15.0)


def _delete_cluster(eks, name: str, budget_s: float) -> None:
    """Delete the cluster once no node group holds it, and wait until it is gone."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))
    delay = 2.0
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still present after {budget_s}s")
        time.sleep(delay)  # backoff: cluster deletion takes minutes
        delay = min(delay * 1.5, 15.0)


def _eks_template(ec2, cluster: str, ng: str) -> dict:
    """The launch template EKS made for the node group, found by the tags EKS gives it."""
    found = ec2.describe_launch_templates(Filters=[
        {"Name": "tag:eks:cluster-name", "Values": [cluster]},
        {"Name": "tag:eks:nodegroup-name", "Values": [ng]},
    ])["LaunchTemplates"]
    assert len(found) == 1, (
        f"expected one launch template tagged for node group {ng}, found {len(found)}"
    )
    return found[0]


def _labels(ec2, template_id: str) -> tuple[dict, str]:
    """The eks.amazonaws.com labels in the template's default user data, and its image id."""
    data = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["$Default"]
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"]
    text = base64.b64decode(data["UserData"]).decode("utf-8")
    return dict(_LABEL.findall(text)), data.get("ImageId", "")


@tags("axis:happy-path", "cap:c3", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
      "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly",
      "depends:aws-managed-policy:AmazonEKS_CNI_Policy")
def run(ctx) -> None:
    """A managed node group's EC2 launch template user data carries eks.amazonaws.com labels for
    its name, ON_DEMAND capacity, image and, when given a template, that template's id and version;
    deleting each group removes the template EKS made for it and keeps the one it was given.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/ml-workload-placement.html
    """
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    network = ctx.network()
    subnets = [network.subnets[zone] for zone in network.availability_zones[:2]]

    cluster_role = _role(ctx, iam, "sim2real-xsvc-eksc-", _EKS_TRUST, ("AmazonEKSClusterPolicy",))
    node_role = _role(ctx, iam, "sim2real-xsvc-eksn-", _EC2_TRUST, _NODE_POLICIES)

    cluster = ctx.unique_name("sim2real-xsvc-ekslt-")
    _create_cluster(eks, {
        "name": cluster, "roleArn": cluster_role,
        "resourcesVpcConfig": {"subnetIds": subnets, "endpointPublicAccess": True,
                               "endpointPrivateAccess": False},
        "tags": {"sim2real": CHECK},
    })
    ctx.on_cleanup(_teardown(lambda: _delete_cluster(eks, cluster, 900.0),
                             "ResourceNotFoundException"))

    own_lt_name = ctx.unique_name("sim2real-xsvc-ekslt-")
    own_lt = ec2.create_launch_template(
        LaunchTemplateName=own_lt_name,
        LaunchTemplateData={"MetadataOptions": {"HttpTokens": "required",
                                                "HttpPutResponseHopLimit": 2}},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]
    own_lt_id = own_lt["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=own_lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert _TEMPLATE_ID.match(own_lt_id), "CreateLaunchTemplate returned an id of unexpected shape"

    _wait_cluster(ctx, eks, cluster)

    plain = ctx.unique_name("sim2real-ng-plain-")
    given = ctx.unique_name("sim2real-ng-given-")
    common = {"clusterName": cluster, "nodeRole": node_role, "subnets": subnets,
              "scalingConfig": {"minSize": 0, "maxSize": 1, "desiredSize": 0},
              "amiType": "AL2023_x86_64_STANDARD", "capacityType": "ON_DEMAND",
              "instanceTypes": ["t3.small"], "tags": {"sim2real": CHECK}}
    eks.create_nodegroup(nodegroupName=plain, **common)
    ctx.on_cleanup(lambda: _delete_nodegroup(eks, cluster, plain, 600.0))
    eks.create_nodegroup(nodegroupName=given, **common,
                         launchTemplate={"id": own_lt_id, "version": "1"})
    ctx.on_cleanup(lambda: _delete_nodegroup(eks, cluster, given, 600.0))
    _wait_nodegroup(ctx, eks, cluster, plain)
    _wait_nodegroup(ctx, eks, cluster, given)

    plain_lt = _eks_template(ec2, cluster, plain)["LaunchTemplateId"]
    given_lt = _eks_template(ec2, cluster, given)["LaunchTemplateId"]
    shapes = [bool(_TEMPLATE_ID.match(t)) for t in (plain_lt, given_lt)]
    assert shapes == [True, True], f"EKS-made template ids matched the lt- shape: {shapes!r}"
    assert own_lt_id not in (plain_lt, given_lt) and plain_lt != given_lt, (
        "the node group given a launch template ran on that template itself, not on a copy"
    )
    plain_labels, plain_image = _labels(ec2, plain_lt)
    given_labels, given_image = _labels(ec2, given_lt)
    shapes = [bool(_IMAGE_ID.match(i)) for i in (plain_image, given_image)]
    assert shapes == [True, True], f"the templates' image ids matched the ami- shape: {shapes!r}"

    images = ec2.describe_images(ImageIds=sorted({plain_image, given_image}))["Images"]
    arches = sorted(image["Architecture"] for image in images)
    assert arches == ["x86_64"], f"the templates' images had architectures {arches!r}"

    expected_plain = {"nodegroup": plain, "capacityType": "ON_DEMAND",
                      "nodegroup-image": plain_image}
    assert plain_labels == expected_plain, (
        f"node group without a template: labels {plain_labels!r}, expected {expected_plain!r}"
    )
    expected_given = {"nodegroup": given, "capacityType": "ON_DEMAND",
                      "nodegroup-image": given_image,
                      "sourceLaunchTemplateId": own_lt_id, "sourceLaunchTemplateVersion": "1"}
    assert given_labels == expected_given, (
        f"node group with a template: labels {given_labels!r}, expected {expected_given!r}"
    )

    _delete_nodegroup(eks, cluster, plain, min(600.0, _left(ctx, 900.0) - 200.0))
    _delete_nodegroup(eks, cluster, given, min(600.0, _left(ctx, 900.0) - 200.0))
    for made in (plain_lt, given_lt):
        gone = _template_gone(ec2, made, min(300.0, _left(ctx, 600.0) - 120.0))
        code, message = gone
        assert code == "InvalidLaunchTemplateId.NotFound", (
            f"a template EKS made, read after its node group was deleted, answered {gone!r}"
        )
        assert message == (
            "At least one of the launch templates specified in the request does not exist."
        ), f"a template EKS made, read after its node group was deleted, answered {gone!r}"
    left = ec2.describe_launch_templates(LaunchTemplateIds=[own_lt_id])["LaunchTemplates"]
    assert [t["LaunchTemplateName"] for t in left] == [own_lt_name], (
        f"the template given to the node group should outlive it; read back {left!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
