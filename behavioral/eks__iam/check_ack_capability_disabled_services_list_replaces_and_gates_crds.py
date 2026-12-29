"""ack-capability-disabled-services-list-replaces-and-gates-crds."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ack-capability-disabled-services-list-replaces-and-gates-crds"
GROUP = "capabilities"
SERVICES = ["eks", "iam"]

_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
# Zone ids where EKS does not place a control plane (EKS user guide, cluster subnet requirements).
_NO_EKS_ZONE_IDS = {"use1-az3", "usw1-az2", "cac1-az3", "cac1-az4", "usw2-az4"}
_TAG = {"sim2real": "ack-disabled-services"}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where any failure but the resource's not-found code raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s, cap_s=30.0):
    """Read, then back off from 2 s up to ``cap_s``, until ``done(value)``; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(cap_s, pause * 1.6)


def _budget(ctx, want, reserve=60.0):
    left = ctx.time_left()
    return want if left is None else max(60.0, min(want, left - reserve))


def _role(ctx, iam, name, principal, actions, managed=()):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": actions}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(
            _teardown(
                lambda n=name, p=policy: iam.detach_role_policy(RoleName=n, PolicyArn=p),
                "NoSuchEntity",
            )
        )
    return arn


def _delete_subnet(ec2, subnet_id):
    """A subnet frees once the cluster's network interfaces in it are released."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(30.0, 3.0 * 2**attempt))


def _network(ctx, ec2):
    """A VPC of the check's own with subnets in two zones EKS serves."""
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        (z["ZoneName"], z["ZoneId"])
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
        if z["ZoneId"] not in _NO_EKS_ZONE_IDS
    )
    assert len(zones) >= 2, f"the Region offers {zones!r}; an EKS cluster needs two zones"
    subnets = []
    for i, (zone, _) in enumerate(zones[:2]):
        sub_spec = [
            {"ResourceType": "subnet", "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
        ]
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.71.{i * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=sub_spec,
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_subnet(ec2, s))
        subnets.append(sid)
    return subnets


def _delete_cluster(eks, name):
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
            time.sleep(min(30.0, 3.0 * 2**attempt))
    _until(lambda: _gone(lambda: eks.describe_cluster(name=name)), bool,
           f"cluster {name} deleted", 1200.0)


def _gone(read):
    """True once ``read()`` answers ResourceNotFoundException."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_capability(eks, cluster, name):
    try:
        eks.delete_capability(clusterName=cluster, capabilityName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until(lambda: _gone(lambda: eks.describe_capability(clusterName=cluster, capabilityName=name)),
           bool, f"capability {name} deleted", 900.0)


def _create_cluster(eks, name, role_arn, subnets):
    """CreateCluster, retrying only while a fresh role is not yet assumable by EKS."""
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={
                    "subnetIds": subnets,
                    "endpointPublicAccess": True,
                    "endpointPrivateAccess": False,
                },
                accessConfig={
                    "authenticationMode": "API",
                    "bootstrapClusterCreatorAdminPermissions": True,
                },
                bootstrapSelfManagedAddons=False,
                tags=dict(_TAG),
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(20.0, 2.0 * 2**attempt))


def _kubeconfig(ctx, workdir, cluster):
    path = os.path.join(workdir, "kubeconfig.json")
    doc = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [
            {
                "name": "own",
                "cluster": {
                    "server": ctx.endpoint_url(cluster["endpoint"]),
                    "certificate-authority-data": cluster["certificateAuthority"]["data"],
                },
            }
        ],
        "users": [
            {
                "name": "own",
                "user": {
                    "exec": {
                        "apiVersion": "client.authentication.k8s.io/v1beta1",
                        "command": "aws",
                        "args": ["eks", "get-token", "--cluster-name", cluster["name"],
                                 "--region", ctx.region],
                        "interactiveMode": "Never",
                    }
                },
            }
        ],
        "contexts": [{"name": "own", "context": {"cluster": "own", "user": "own"}}],
        "current-context": "own",
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return path


def _crds(ctx, kubeconfig):
    """Names of the custom resource definitions the cluster serves."""
    r = subprocess.run(
        ["kubectl", "--kubeconfig", kubeconfig, "get", "crd", "-o", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=90,
    )
    assert r.returncode == 0, f"kubectl get crd failed: {r.stderr[-400:]}"
    return {item["metadata"]["name"] for item in json.loads(r.stdout)["items"]}


def _of(names, service):
    return sorted(n for n in names if n.endswith(f".{service}.services.k8s.aws"))


def _kinds(names, service):
    """The plural resource names of a service's CRDs (``buckets`` of ``buckets.s3...``)."""
    return {n.split(".", 1)[0] for n in _of(names, service)}


def _capability(eks, cluster, name):
    return eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"]


def _settled(cap):
    assert cap["status"] != "CREATE_FAILED", (
        f"capability reached {cap['status']!r}: {cap.get('health')!r}"
    )
    return cap["status"] == "ACTIVE"


# depends:aws-managed-policy:AmazonEKSClusterPolicy — the cluster role's canonical service policy.
@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "dp:native",
    "plane:control",
    "plane:data",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """UpdateCapability's ack.disabledServices replaces the whole list, omitting it keeps the list,
    and an empty list turns every service back on: each re-enabled service's CRDs appear in-cluster.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/create-ack-capability.html
    """
    require_tools("kubectl", "aws")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")

    cluster_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-ackcl-"), "eks.amazonaws.com",
                         ["sts:AssumeRole"], managed=[_CLUSTER_POLICY])
    cap_role_name = ctx.unique_name("sim2real-xsvc-ackcap-")
    cap_role = _role(ctx, iam, cap_role_name, "capabilities.eks.amazonaws.com",
                     ["sts:AssumeRole", "sts:TagSession"])
    subnets = _network(ctx, ec2)

    name = ctx.unique_name("sim2real-xsvc-ack-")
    _create_cluster(eks, name, cluster_role, subnets)
    ctx.on_cleanup(lambda n=name: _delete_cluster(eks, n))
    cluster = _until(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        f"cluster {name} ACTIVE", _budget(ctx, 1200.0),
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}"

    cap_name = ctx.unique_name("sim2real-ack-")
    eks.create_capability(
        clusterName=name,
        capabilityName=cap_name,
        type="ACK",
        roleArn=cap_role,
        deletePropagationPolicy="RETAIN",
        configuration={"ack": {"disabledServices": ["s3", "sqs"]}},
        tags=dict(_TAG),
    )
    ctx.on_cleanup(lambda: _delete_capability(eks, name, cap_name))
    cap = _until(lambda: _capability(eks, name, cap_name), _settled,
                 f"capability {cap_name} ACTIVE", _budget(ctx, 900.0))
    assert cap["configuration"]["ack"]["disabledServices"] == ["s3", "sqs"], (
        f"created list read back as {cap['configuration']['ack']!r}"
    )

    # The capability grants its own IAM role cluster access through an access entry.
    own_arn = iam.get_role(RoleName=cap_role_name)["Role"]["Arn"]
    entries = []
    for page in eks.get_paginator("list_access_entries").paginate(clusterName=name):
        entries.extend(page["accessEntries"])
    assert own_arn in entries, f"no access entry for the capability role among {len(entries)}"

    with tempfile.TemporaryDirectory() as workdir:
        kubeconfig = _kubeconfig(ctx, workdir, cluster)
        # A service left on installs its CRDs: the barrier before reading the disabled ones.
        names = _until(lambda: _crds(ctx, kubeconfig), lambda n: _of(n, "dynamodb"),
                       "dynamodb CRDs installed", _budget(ctx, 600.0))
        assert _of(names, "s3") == [] and _of(names, "sqs") == [], (
            f"services disabled at create still installed CRDs: "
            f"{_of(names, 's3') + _of(names, 'sqs')!r}"
        )

        # A list replaces the previous one: naming only sqs turns s3 back on.
        eks.update_capability(clusterName=name, capabilityName=cap_name,
                              configuration={"ack": {"disabledServices": ["sqs"]}})
        cap = _until(
            lambda: _capability(eks, name, cap_name),
            lambda c: _settled(c) and c["configuration"]["ack"]["disabledServices"] == ["sqs"],
            "capability ACTIVE with disabledServices ['sqs']", _budget(ctx, 900.0),
        )
        names = _until(lambda: _crds(ctx, kubeconfig), lambda n: _of(n, "s3"),
                       "s3 CRDs installed after re-enable", _budget(ctx, 600.0))
        assert "buckets" in _kinds(names, "s3"), f"s3 CRDs now served: {_of(names, 's3')!r}"
        assert _of(names, "sqs") == [], f"sqs, still disabled, installed {_of(names, 'sqs')!r}"

        # Omitting the list leaves it unchanged.
        eks.update_capability(clusterName=name, capabilityName=cap_name,
                              configuration={"ack": {"enableCrossNamespace": True}})
        cap = _until(
            lambda: _capability(eks, name, cap_name),
            lambda c: _settled(c) and c["configuration"]["ack"].get("enableCrossNamespace") is True,
            "capability ACTIVE with enableCrossNamespace true", _budget(ctx, 900.0),
        )
        assert cap["configuration"]["ack"]["disabledServices"] == ["sqs"], (
            f"an update omitting disabledServices changed it: {cap['configuration']['ack']!r}"
        )
        names = _crds(ctx, kubeconfig)
        assert _of(names, "sqs") == [], (
            f"sqs, kept disabled by the omitted list, installed {_of(names, 'sqs')!r}"
        )
        assert "buckets" in _kinds(names, "s3"), (
            f"s3 CRDs no longer served after the omitted list: {_of(names, 's3')!r}"
        )

        # An empty list re-enables the last disabled service.
        eks.update_capability(clusterName=name, capabilityName=cap_name,
                              configuration={"ack": {"disabledServices": []}})
        _until(
            lambda: _capability(eks, name, cap_name),
            lambda c: _settled(c) and c["configuration"]["ack"].get("disabledServices", []) == [],
            "capability ACTIVE with no disabled service", _budget(ctx, 900.0),
        )
        names = _until(lambda: _crds(ctx, kubeconfig), lambda n: _of(n, "sqs"),
                       "sqs CRDs installed after the empty list", _budget(ctx, 600.0))
        assert "queues" in _kinds(names, "sqs"), f"sqs CRDs now served: {_of(names, 'sqs')!r}"
        assert "buckets" in _kinds(names, "s3"), (
            f"s3 CRDs no longer served after the empty list: {_of(names, 's3')!r}"
        )
        cap = _capability(eks, name, cap_name)
        assert cap["configuration"]["ack"].get("disabledServices", []) == [], (
            f"the empty list read back as {cap['configuration']['ack']!r}"
        )
        assert cap["configuration"]["ack"]["enableCrossNamespace"] is True, (
            f"the disabledServices update reset enableCrossNamespace: {cap['configuration']['ack']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
