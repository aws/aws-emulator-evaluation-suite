"""addon-update-preserve-keeps-a-cluster-edit-and-the-irsa-role-annotation."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "addon-update-preserve-keeps-a-cluster-edit-and-the-irsa-role-annotation"
GROUP = "addons"
SERVICES = ["eks", "iam"]

_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
# Zone ids where EKS does not place a control plane (EKS user guide, cluster subnet requirements).
_NO_EKS_ZONE_IDS = {"use1-az3", "usw1-az2", "cac1-az3", "cac1-az4", "usw2-az4"}
_TAG = {"sim2real": "addon-preserve"}
_EDITED = ("WARM_ENI_TARGET", "3")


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
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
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
            CidrBlock=f"10.72.{i * 16}.0/20",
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


def _kubectl(ctx, kubeconfig, *args):
    r = subprocess.run(
        ["kubectl", "--kubeconfig", kubeconfig, "-n", "kube-system", *args],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=90,
    )
    assert r.returncode == 0, f"kubectl {args[0]} failed: {r.stderr[-400:]}"
    return r.stdout


def _aws_node(ctx, kubeconfig):
    """(image, env as a dict) of the aws-node container of the aws-node DaemonSet."""
    ds = json.loads(_kubectl(ctx, kubeconfig, "get", "daemonset", "aws-node", "-o", "json"))
    container = next(
        c for c in ds["spec"]["template"]["spec"]["containers"] if c["name"] == "aws-node"
    )
    return container["image"], {e["name"]: e.get("value") for e in container.get("env", [])}


def _version_key(version):
    """v1.19.2-eksbuild.3 -> (1, 19, 2, 3)."""
    core, _, build = version.lstrip("v").partition("-eksbuild.")
    return tuple(int(p) for p in core.split(".")) + (int(build or 0),)


def _addon(eks, cluster):
    return eks.describe_addon(clusterName=cluster, addonName="vpc-cni")["addon"]


def _addon_settled(addon):
    assert addon["status"] not in ("CREATE_FAILED", "UPDATE_FAILED"), (
        f"vpc-cni reached {addon['status']!r}: {addon.get('health')!r}"
    )
    return addon["status"] == "ACTIVE"


def _delete_addon(eks, cluster):
    try:
        eks.delete_addon(clusterName=cluster, addonName="vpc-cni")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until(lambda: _gone(lambda: _addon(eks, cluster)), bool, "vpc-cni deleted", 600.0)


def _irsa_role(ctx, iam, name, provider_arn, issuer_host):
    """A role the cluster's OIDC provider federates for the aws-node service account."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": provider_arn},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        f"{issuer_host}:sub": "system:serviceaccount:kube-system:aws-node",
                        f"{issuer_host}:aud": "sts.amazonaws.com",
                    }
                },
            }
        ],
    }
    for attempt in range(6):
        try:
            arn = iam.create_role(
                RoleName=name,
                AssumeRolePolicyDocument=json.dumps(trust),
                Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
            )["Role"]["Arn"]
            break
        except ClientError as exc:
            # A just-created OIDC provider can be refused as a principal until IAM sees it.
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 5:
                raise
            time.sleep(2.0 * 2**attempt)
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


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
    """UpdateAddon with resolveConflicts PRESERVE moves the add-on to its new version while keeping
    a value edited in the cluster, and the IAM role named as serviceAccountRoleArn stays annotated.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateAddon.html
    """
    require_tools("kubectl", "aws")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")

    cluster_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-prcl-"), "eks.amazonaws.com",
                         ["sts:AssumeRole"], managed=[_CLUSTER_POLICY])
    subnets = _network(ctx, ec2)

    name = ctx.unique_name("sim2real-xsvc-pre-")
    _create_cluster(eks, name, cluster_role, subnets)
    ctx.on_cleanup(lambda n=name: _delete_cluster(eks, n))
    cluster = _until(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        f"cluster {name} ACTIVE", _budget(ctx, 1200.0),
    )
    assert cluster["status"] == "ACTIVE", f"cluster ended {cluster['status']!r}"

    issuer = cluster["identity"]["oidc"]["issuer"]
    issuer_host = issuer.removeprefix("https://")
    provider = iam.create_open_id_connect_provider(
        Url=issuer,
        ClientIDList=["sts.amazonaws.com"],
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["OpenIDConnectProviderArn"]
    ctx.on_cleanup(
        _teardown(
            lambda p=provider: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=p),
            "NoSuchEntity",
        )
    )
    role_name = ctx.unique_name("sim2real-xsvc-prnode-")
    role_arn = _irsa_role(ctx, iam, role_name, provider, issuer_host)

    versions = []
    for page in eks.get_paginator("describe_addon_versions").paginate(
        addonName="vpc-cni", kubernetesVersion=cluster["version"]
    ):
        for addon in page["addons"]:
            versions.extend(addon["addonVersions"])
    defaults = [
        v["addonVersion"] for v in versions
        if any(c.get("defaultVersion") for c in v["compatibilities"])
    ]
    assert len(defaults) == 1, f"expected one default vpc-cni version, got {defaults!r}"
    target = defaults[0]
    older = sorted(
        (v["addonVersion"] for v in versions if _version_key(v["addonVersion"]) < _version_key(target)),
        key=_version_key,
    )
    assert older, f"no vpc-cni version below the default {target!r} for {cluster['version']!r}"
    start = older[-1]

    eks.create_addon(
        clusterName=name,
        addonName="vpc-cni",
        addonVersion=start,
        serviceAccountRoleArn=role_arn,
        tags=dict(_TAG),
    )
    ctx.on_cleanup(lambda: _delete_addon(eks, name))
    addon = _until(lambda: _addon(eks, name), _addon_settled, "vpc-cni ACTIVE",
                   _budget(ctx, 600.0))
    assert addon["addonVersion"] == start, f"created at {addon['addonVersion']!r}, asked {start!r}"

    with tempfile.TemporaryDirectory() as workdir:
        kubeconfig = _kubeconfig(ctx, workdir, cluster)
        image, env = _aws_node(ctx, kubeconfig)
        assert image.endswith(":" + start), f"aws-node runs {image!r} for add-on {start!r}"
        assert env.get(_EDITED[0]) != _EDITED[1], f"{_EDITED[0]} already {env.get(_EDITED[0])!r}"

        _kubectl(ctx, kubeconfig, "set", "env", "daemonset/aws-node", "-c", "aws-node",
                 f"{_EDITED[0]}={_EDITED[1]}")
        _, env = _aws_node(ctx, kubeconfig)
        assert env.get(_EDITED[0]) == _EDITED[1], f"the edit read back as {env.get(_EDITED[0])!r}"

        update = eks.update_addon(
            clusterName=name, addonName="vpc-cni", addonVersion=target,
            serviceAccountRoleArn=role_arn, resolveConflicts="PRESERVE",
        )["update"]
        done = _until(
            lambda: eks.describe_update(name=name, updateId=update["id"],
                                        addonName="vpc-cni")["update"],
            lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
            "the add-on update to finish", _budget(ctx, 900.0),
        )
        assert done["status"] == "Successful", f"update ended {done['status']!r}: {done['errors']!r}"
        addon = _until(lambda: _addon(eks, name), _addon_settled, "vpc-cni ACTIVE after update",
                       _budget(ctx, 600.0))
        assert addon["addonVersion"] == target, f"add-on reads {addon['addonVersion']!r}"

        image, env = _aws_node(ctx, kubeconfig)
        assert image.endswith(":" + target), f"after the update aws-node runs {image!r}"
        assert env.get(_EDITED[0]) == _EDITED[1], (
            f"PRESERVE dropped the edited {_EDITED[0]}: now {env.get(_EDITED[0])!r}"
        )
        sa = json.loads(_kubectl(ctx, kubeconfig, "get", "serviceaccount", "aws-node", "-o", "json"))
        annotated = sa["metadata"].get("annotations", {}).get("eks.amazonaws.com/role-arn")
        assert annotated == iam.get_role(RoleName=role_name)["Role"]["Arn"], (
            f"aws-node service account annotates {annotated!r}, not the IAM role's ARN"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
