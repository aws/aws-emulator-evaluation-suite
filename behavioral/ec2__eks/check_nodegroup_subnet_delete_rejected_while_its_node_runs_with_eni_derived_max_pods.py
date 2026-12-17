"""nodegroup-subnet-delete-rejected-while-its-node-runs-with-eni-derived-max-pods."""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
import time

from botocore.credentials import Credentials
from botocore.exceptions import ClientError
from botocore.signers import RequestSigner

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "nodegroup-subnet-delete-rejected-while-its-node-runs-with-eni-derived-max-pods"
GROUP = "managed-nodes"
SERVICES = ["ec2", "eks"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_NODE_TYPE = "t3.small"
_VPC_CIDR = "10.73.0.0/16"
_PLANE_CIDRS = ("10.73.0.0/24", "10.73.1.0/24")
_NODE_CIDR = "10.73.8.0/24"
# Zones that cannot host an EKS control plane, by zone ID.
_NO_EKS_ZONE_IDS = {"use1-az3", "usw2-az4", "cac1-az3"}
_CLUSTER_WAIT_S = 1500
_NODEGROUP_WAIT_S = 1200
_RELEASE_WAIT_S = 900
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_NODE_POLICIES = (
    "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy",
    "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy",
    "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly",
)


def _ec2_id(value, prefix: str, what: str) -> str:
    """Return ``value`` once it is ``<prefix>-`` and the 8 or 17 hex digits EC2 documents."""
    assert isinstance(value, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{8}}(?:[0-9a-f]{{9}})?", value), (
        f"{what} has another shape: {value!r}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, ok, what: str, cap_s: float):
    """Read until ``ok(value)``; back off from 2 s and raise with the last value at the deadline."""
    left = ctx.time_left()
    left = 3600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(cap_s, left - 60.0))
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {answer!r}")


def _role(ctx, iam, label: str, principal: str, policies) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    arn = iam.create_role(
        RoleName=name, Tags=_LABEL,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    assert arn.endswith(f":role/{name}"), f"CreateRole answered an ARN of another shape: {arn!r}"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p),
                                 "NoSuchEntity"))
    return arn


def _zones(ec2) -> list[str]:
    """Available zones that offer the node type and can host the control plane, by name."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered and z["ZoneId"] not in _NO_EKS_ZONE_IDS
    )
    assert len(zones) >= 2, f"zones offering {_NODE_TYPE} that host EKS: {zones!r}; two are needed"
    return zones[:2]


def _subnet_enis(ec2, subnet_id: str) -> list[str]:
    rows = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    ):
        rows += [e["NetworkInterfaceId"] for e in page["NetworkInterfaces"]]
    return rows


def _vpc_leftovers(ec2, vpc_id: str, mine: set[str]) -> dict:
    """Interfaces, and groups other than the default one and the check's own, left in the VPC."""
    flt = [{"Name": "vpc-id", "Values": [vpc_id]}]
    enis = [e["NetworkInterfaceId"] for p in ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=flt) for e in p["NetworkInterfaces"]]
    sgs = [g["GroupId"] for p in ec2.get_paginator("describe_security_groups").paginate(Filters=flt)
           for g in p["SecurityGroups"] if g["GroupName"] != "default" and g["GroupId"] not in mine]
    return {"interfaces": enis, "groups": sgs}


def _cluster_state(eks, name: str) -> str:
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _nodegroup_state(eks, cluster: str, name: str) -> str:
    try:
        return eks.describe_nodegroup(clusterName=cluster, nodegroupName=name)["nodegroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _token(ctx, cluster: str) -> str:
    """A Kubernetes bearer token: a presigned STS GetCallerIdentity bound to the cluster name."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    sts = ctx.client("sts")
    signer = RequestSigner(sts.meta.service_model.service_id, ctx.region, "sts", "v4", creds, sts.meta.events)
    url = signer.generate_presigned_url(
        {"method": "GET", "body": {}, "context": {}, "headers": {"x-k8s-aws-id": cluster},
         "url": ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com")
         + "/?Action=GetCallerIdentity&Version=2011-06-15"},
        region_name=ctx.region, expires_in=60, operation_name="",
    )
    return "k8s-aws-v1." + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _nodes(ctx, cluster: dict, workdir: str) -> list[dict]:
    """The cluster's nodes as kubectl reads them from the published API server."""
    server = ctx.endpoint_url(cluster["endpoint"])
    entry: dict = {"server": server}
    if ctx.http_verify is False:
        entry["insecure-skip-tls-verify"] = True
    else:
        pem = base64.b64decode(cluster["certificateAuthority"]["data"])
        if isinstance(ctx.http_verify, str):
            with open(ctx.http_verify, "rb") as fh:
                pem = pem.rstrip(b"\n") + b"\n" + fh.read()
        entry["certificate-authority-data"] = base64.b64encode(pem).decode()
    path = os.path.join(workdir, "kubeconfig.json")
    with open(path, "w") as fh:
        json.dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": entry}],
            "users": [{"name": "c", "user": {"token": _token(ctx, cluster["name"])}}],
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "c"}}],
        }, fh)
    env = dict(ctx.subprocess_env(), KUBECONFIG=path)
    proc = subprocess.run(["kubectl", "get", "nodes", "-o", "json"], env=env,
                          capture_output=True, text=True, timeout=90)
    assert proc.returncode == 0, f"kubectl get nodes failed (rc={proc.returncode}): {proc.stderr[-400:]}"
    return json.loads(proc.stdout)["items"]


def _ready(node: dict) -> bool:
    return any(c["type"] == "Ready" and c["status"] == "True" for c in node["status"].get("conditions", []))


# depends:aws-managed-policy — the canonical EKS cluster and worker node service-role policies.
@tags("axis:rejection", "cap:c3", "cap:c5", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy",
      "depends:aws-managed-policy:AmazonEKSWorkerNodePolicy",
      "depends:aws-managed-policy:AmazonEKS_CNI_Policy",
      "depends:aws-managed-policy:AmazonEC2ContainerRegistryReadOnly",
      "dp:native", "plane:control", "plane:data")
def run(ctx) -> None:
    """A managed node group with no launch template gives its node the max pods its EC2 type's ENI
    limits yield, and the node's subnet cannot be deleted until the node group is gone.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/choosing-instance-type.html
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/subnet-deleting.html
    """
    require_tools("kubectl")
    ec2, eks, iam = ctx.client("ec2"), ctx.client("eks"), ctx.client("iam")

    net = ec2.describe_instance_types(InstanceTypes=[_NODE_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    enis, per_eni = net["MaximumNetworkInterfaces"], net["Ipv4AddressesPerInterface"]
    assert enis >= 1 and per_eni >= 2, f"{_NODE_TYPE} reports {enis} interfaces of {per_eni} addresses"
    want_pods = enis * (per_eni - 1) + 2

    cluster_role = _role(ctx, iam, "ekscp", "eks.amazonaws.com", [_CLUSTER_POLICY])
    node_role = _role(ctx, iam, "eksnode", "ec2.amazonaws.com", _NODE_POLICIES)

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": _LABEL}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _ec2_id(vpc_id, "vpc", "the CreateVpc id")
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _LABEL}])["InternetGateway"]
    igw_id = igw["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    _ec2_id(igw_id, "igw", "the CreateInternetGateway id")
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    rtb = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "route-table", "Tags": _LABEL}])["RouteTable"]
    rtb_id = rtb["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb_id), "InvalidRouteTableID.NotFound"))
    _ec2_id(rtb_id, "rtb", "the CreateRouteTable id")
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)

    zones = _zones(ec2)
    subnet_ids = []
    for cidr, zone in [*zip(_PLANE_CIDRS, zones), (_NODE_CIDR, zones[0])]:
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        _ec2_id(sid, "subnet", "a CreateSubnet id")
        assoc = ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=sid)["AssociationId"]
        ctx.on_cleanup(_teardown(lambda a=assoc: ec2.disassociate_route_table(AssociationId=a),
                                 "InvalidAssociationID.NotFound"))
        _ec2_id(assoc, "rtbassoc", "an AssociateRouteTable association id")
        subnet_ids.append(sid)
    plane_subnets, node_subnet = subnet_ids[:2], subnet_ids[2]
    ec2.modify_subnet_attribute(SubnetId=node_subnet, MapPublicIpOnLaunch={"Value": True})

    # What the cluster and its nodes leave in the VPC goes with them; wait for it before the network.
    ctx.on_cleanup(lambda: _until(ctx, lambda: _vpc_leftovers(ec2, vpc_id, set()),
                                  lambda v: not v["interfaces"] and not v["groups"],
                                  "the cluster's interfaces and groups to leave the VPC", _RELEASE_WAIT_S))

    name = ctx.unique_name("sim2real-xsvc-ekspods-")
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name, roleArn=cluster_role, tags={"sim2real": CHECK},
                resourcesVpcConfig={"subnetIds": plane_subnets, "endpointPublicAccess": True,
                                    "endpointPrivateAccess": True, "publicAccessCidrs": ctx.ingress_cidrs()},
                accessConfig={"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": True},
            )
            break
        except ClientError as exc:
            # EKS refuses a role made moments ago until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    def _drop_cluster() -> None:
        _teardown(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")()
        _until(ctx, lambda: _cluster_state(eks, name), lambda s: s == "GONE", "the cluster to be deleted", 1200)

    ctx.on_cleanup(_drop_cluster)
    state = _until(ctx, lambda: _cluster_state(eks, name), lambda s: s in ("ACTIVE", "FAILED"),
                   "the cluster to become ACTIVE", _CLUSTER_WAIT_S)
    assert state == "ACTIVE", f"the cluster settled as {state!r}"
    cluster = eks.describe_cluster(name=name)["cluster"]

    group = ctx.unique_name("sim2real-xsvc-ekspods-ng-")
    for attempt in range(10):
        try:
            eks.create_nodegroup(
                clusterName=name, nodegroupName=group, nodeRole=node_role, subnets=[node_subnet],
                instanceTypes=[_NODE_TYPE], amiType="AL2023_x86_64_STANDARD", capacityType="ON_DEMAND",
                scalingConfig={"minSize": 1, "maxSize": 1, "desiredSize": 1}, tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    def _drop_nodegroup() -> None:
        _teardown(lambda: eks.delete_nodegroup(clusterName=name, nodegroupName=group), "ResourceNotFoundException")()
        _until(ctx, lambda: _nodegroup_state(eks, name, group), lambda s: s == "GONE",
               "the node group to be deleted", _NODEGROUP_WAIT_S)

    ctx.on_cleanup(_drop_nodegroup)
    state = _until(ctx, lambda: _nodegroup_state(eks, name, group),
                   lambda s: s in ("ACTIVE", "CREATE_FAILED", "DEGRADED"), "the node group to become ACTIVE",
                   _NODEGROUP_WAIT_S)
    assert state == "ACTIVE", f"the node group settled as {state!r}"

    with tempfile.TemporaryDirectory() as workdir:
        nodes = _until(ctx, lambda: _nodes(ctx, cluster, workdir), lambda n: len(n) == 1 and _ready(n[0]),
                       "the node group's one node to be Ready", 600)
    node = nodes[0]
    labels = node["metadata"].get("labels", {})
    assert labels.get("eks.amazonaws.com/nodegroup") == group, (
        f"the node carries node group label {labels.get('eks.amazonaws.com/nodegroup')!r}, expected the group made"
    )
    pods = (node["status"]["capacity"].get("pods"), node["status"]["allocatable"].get("pods"))
    assert pods == (str(want_pods), str(want_pods)), (
        f"the {_NODE_TYPE} node reports pods capacity and allocatable {pods!r}; its {enis} interfaces of "
        f"{per_eni} addresses give {want_pods}"
    )
    instance_id = node["spec"]["providerID"].rsplit("/", 1)[-1]
    _ec2_id(instance_id, "i", "the instance id in the node's provider ID")
    placed = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert (placed["SubnetId"], placed["InstanceType"]) == (node_subnet, _NODE_TYPE), (
        f"the node's instance reads (subnet, type) {(placed['SubnetId'], placed['InstanceType'])!r}; "
        f"expected {(node_subnet, _NODE_TYPE)!r}"
    )

    got = _refusal(lambda: ec2.delete_subnet(SubnetId=node_subnet))
    assert got == ("DependencyViolation", f"The subnet '{node_subnet}' has dependencies and cannot be deleted."), (
        f"deleting the subnet the node runs in answered {got!r}"
    )
    kept = ec2.describe_subnets(SubnetIds=[node_subnet])["Subnets"]
    assert [s["SubnetId"] for s in kept] == [node_subnet], f"the refused subnet reads {kept!r}"

    _drop_nodegroup()
    _until(ctx, lambda: _subnet_enis(ec2, node_subnet), lambda v: not v,
           "the node's interfaces to leave its subnet", _RELEASE_WAIT_S)
    ec2.delete_subnet(SubnetId=node_subnet)
    gone = _refusal(lambda: ec2.describe_subnets(SubnetIds=[node_subnet]))
    assert gone == ("InvalidSubnetID.NotFound", f"The subnet ID '{node_subnet}' does not exist"), (
        f"reading the deleted node subnet answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
