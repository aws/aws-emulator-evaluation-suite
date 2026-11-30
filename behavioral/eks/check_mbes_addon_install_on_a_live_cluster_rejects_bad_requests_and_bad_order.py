"""mbes-addon-install-on-a-live-cluster-rejects-bad-requests-and-bad-order."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mbes-addon-install-on-a-live-cluster-rejects-bad-requests-and-bad-order"
GROUP = "addon-install"
SERVICES = ["eks"]

#: A new cluster takes roughly 8-10 minutes to become ACTIVE; the bound leaves headroom.
_CLUSTER_DEADLINE_S = 1500.0
_ADDON_DEADLINE_S = 600.0
# Cluster delete 900 s + network 600 s fit the 1800 s cleanup budget.
_CLUSTER_DELETE_DEADLINE_S = 900.0

_CERT_MANAGER = "cert-manager"
_OPERATOR = "amazon-sagemaker-hyperpod-training-operator"
_EKS_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_EKS_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "cac1-az3"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On an ACTIVE cluster, malformed CreateAddon calls are 400s, absent add-ons 404, a duplicate 409.

    The operator installed without cert-manager settles CREATE_FAILED (K8sResourceNotFound), and
    no rejected call leaves an add-on behind.
    """
    eks = ctx.client("eks")
    est: dict = {}
    # Registered BEFORE anything is created; LIFO: cluster, then role, then network.
    ctx.on_cleanup(lambda: _teardown_network(ctx, est))
    ctx.on_cleanup(lambda: _teardown_role(ctx, est))
    ctx.on_cleanup(lambda: _teardown_cluster(ctx, est))
    version = _cluster_version(ctx)
    _network(ctx, est)
    _cluster_role(ctx, est)
    cluster = _cluster(ctx, est, version)
    assert cluster["status"] == "ACTIVE", f"the cluster reached {cluster['status']!r}, not ACTIVE"
    name = est["cluster"]

    # The ordering fault first, while cert-manager is genuinely absent. It is asynchronous, so it is
    # read from DescribeAddon once the status leaves CREATING, not from the create call.
    assert eks.list_addons(clusterName=name)["addons"] == [], "the fresh cluster must carry no add-ons"
    eks.create_addon(clusterName=name, addonName=_OPERATOR)
    op = _settled(ctx, name, _OPERATOR)
    codes = [i.get("code") for i in (op.get("health") or {}).get("issues") or []]
    assert (op["status"], codes) == ("CREATE_FAILED", ["K8sResourceNotFound"]), (
        f"the operator installed without cert-manager must settle CREATE_FAILED with K8sResourceNotFound; "
        f"got {op['status']!r} {codes!r}"
    )
    eks.delete_addon(clusterName=name, addonName=_OPERATOR)
    _poll(lambda: eks.list_addons(clusterName=name)["addons"], lambda lst: lst == [],
          timeout_s=_ADDON_DEADLINE_S, interval_s=5.0, description="the failed operator removed")

    newest_unsupported = _unsupported_version(ctx, _CERT_MANAGER, version)
    rejected = {
        "unknown-addon": lambda: eks.create_addon(clusterName=name, addonName="sim2real-no-such-addon"),
        "unsupported-version": lambda: eks.create_addon(
            clusterName=name, addonName=_CERT_MANAGER, addonVersion=newest_unsupported),
        "bad-resolve-conflicts": lambda: eks.create_addon(
            clusterName=name, addonName=_CERT_MANAGER, resolveConflicts="BANANA"),
        "bad-configuration-values": lambda: eks.create_addon(
            clusterName=name, addonName=_CERT_MANAGER, configurationValues=json.dumps({"sim2realNotAKey": 1})),
    }
    got = {k: _code(fn) for k, fn in rejected.items()}
    want = {
        "unknown-addon": ("InvalidParameterException", 400,
                          f"Addon sim2real-no-such-addon specified is not supported in {version} "
                          f"kubernetes version"),
        "unsupported-version": ("InvalidParameterException", 400,
                                "Addon version specified is not supported"),
        "bad-resolve-conflicts": ("InvalidParameterException", 400,
                                  "Resolve conflicts option BANANA is not supported for operation "
                                  "CreateAddon"),
        "bad-configuration-values": ("InvalidParameterException", 400,
                                     "ConfigurationValue provided in request is not supported: Json "
                                     "schema validation failed with error: [$.sim2realNotAKey: is not "
                                     "defined in the schema and the schema does not allow additional "
                                     "properties]"),
    }
    assert got == want, f"each malformed CreateAddon must be refused {want!r}; got {got!r}"
    assert eks.list_addons(clusterName=name)["addons"] == [], "no rejected CreateAddon may leave an add-on"

    absent = {
        "DescribeAddon": lambda: eks.describe_addon(clusterName=name, addonName=_CERT_MANAGER),
        "UpdateAddon": lambda: eks.update_addon(clusterName=name, addonName=_CERT_MANAGER),
        "DeleteAddon": lambda: eks.delete_addon(clusterName=name, addonName=_CERT_MANAGER),
    }
    got = {k: _code(fn) for k, fn in absent.items()}
    not_found = ("ResourceNotFoundException", 404, "The requested resource does not exist.")
    assert got == {k: not_found for k in absent}, (
        f"operations on an add-on the cluster does not have must be {not_found!r}; got {got!r}"
    )

    # Positive control: the same cluster accepts a well-formed install and reads it back.
    created = eks.create_addon(clusterName=name, addonName=_CERT_MANAGER)["addon"]
    assert created["addonName"] == _CERT_MANAGER and created["clusterName"] == name, (
        f"positive control: CreateAddon must echo the add-on and cluster; got {created!r}"
    )
    assert eks.list_addons(clusterName=name)["addons"] == [_CERT_MANAGER], "positive control: cert-manager listed"
    dup = _code(lambda: eks.create_addon(clusterName=name, addonName=_CERT_MANAGER))
    in_use = ("ResourceInUseException", 409, "Addon already exists.")
    assert dup == in_use, f"a second CreateAddon must be {in_use!r}; got {dup!r}"
    assert eks.list_addons(clusterName=name)["addons"] == [_CERT_MANAGER], "the duplicate must not add a second entry"


def _code(fn) -> tuple:
    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    return ("SUCCEEDED", 200, "")


def _poll(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _cluster_version(ctx) -> str:
    """The newest STANDARD_SUPPORT Kubernetes version both add-ons list as compatible."""
    eks = ctx.client("eks")
    standard = [v["clusterVersion"] for v in eks.describe_cluster_versions()["clusterVersions"]
                if v.get("versionStatus") == "STANDARD_SUPPORT"]
    supported = None
    for addon in (_CERT_MANAGER, _OPERATOR):
        entry = eks.describe_addon_versions(addonName=addon)["addons"][0]
        mine = {c["clusterVersion"] for v in entry["addonVersions"] for c in v["compatibilities"]}
        supported = mine if supported is None else supported & mine
    both = sorted((v for v in standard if v in supported), key=lambda v: tuple(int(p) for p in v.split(".")))
    assert both, f"no STANDARD_SUPPORT version {standard!r} supports both add-ons ({sorted(supported)!r})"
    return both[-1]


def _unsupported_version(ctx, addon: str, version: str) -> str:
    """A REAL catalog version of the add-on that does not list this cluster version."""
    entry = ctx.client("eks").describe_addon_versions(addonName=addon)["addons"][0]
    out = [v["addonVersion"] for v in entry["addonVersions"]
           if all(c["clusterVersion"] != version for c in v["compatibilities"])]
    assert out, f"the catalog must hold a {addon} version that does not support {version}"
    return out[0]


def _network(ctx, est: dict) -> None:
    ec2 = ctx.client("ec2")
    zones = [z for z in ec2.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                 {"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneId"] not in _EKS_UNSUPPORTED_AZ_IDS]
    zones = sorted(zones, key=lambda z: z["ZoneName"])[:2]
    assert len(zones) == 2, f"the region must offer two EKS-supported AZs; it offers {zones!r}"
    est["vpc"] = ec2.create_vpc(CidrBlock="10.81.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-mbes-vpc-")}]}])["Vpc"]["VpcId"]
    est["subnets"] = []
    for i, z in enumerate(zones):
        est["subnets"].append(ec2.create_subnet(
            VpcId=est["vpc"], CidrBlock=f"10.81.{i}.0/24", AvailabilityZone=z["ZoneName"])["Subnet"]["SubnetId"])


def _cluster_role(ctx, est: dict) -> None:
    iam = ctx.client("iam")
    est["role"] = ctx.unique_name("sim2real-mbes-eks-role-")
    est["role_arn"] = iam.create_role(RoleName=est["role"], AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                       "Action": ["sts:AssumeRole", "sts:TagSession"]}]}))["Role"]["Arn"]
    iam.attach_role_policy(RoleName=est["role"], PolicyArn=_EKS_CLUSTER_POLICY)


def _cluster(ctx, est: dict, version: str) -> dict:
    eks = ctx.client("eks")
    est["cluster"] = ctx.unique_name("sim2real-mbes-eks-")
    deadline = time.monotonic() + 120
    while True:
        try:
            eks.create_cluster(name=est["cluster"], version=version, roleArn=est["role_arn"],
                               resourcesVpcConfig={"subnetIds": est["subnets"]})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterException" or "role" not in err.get("Message", "").lower()
                    or time.monotonic() > deadline):
                raise
            time.sleep(5)  # bounded retry of IAM role assumability, the one transient refusal
    est["cluster_created"] = True
    return _poll(lambda: eks.describe_cluster(name=est["cluster"])["cluster"],
                 lambda c: c["status"] != "CREATING",
                 timeout_s=_CLUSTER_DEADLINE_S, interval_s=15.0, description=f"cluster {est['cluster']} left CREATING")


def _settled(ctx, cluster: str, addon: str) -> dict:
    eks = ctx.client("eks")
    return _poll(lambda: eks.describe_addon(clusterName=cluster, addonName=addon)["addon"],
                 lambda a: a["status"] != "CREATING",
                 timeout_s=_ADDON_DEADLINE_S, interval_s=10.0, description=f"{addon} left CREATING")


def _teardown_cluster(ctx, est: dict) -> None:
    """Delete the cluster (add-ons go with it) and wait until it is gone; only not-found is tolerated."""
    if not est.get("cluster_created"):
        return
    eks = ctx.client("eks")
    try:
        eks.delete_cluster(name=est["cluster"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _gone(lambda: eks.describe_cluster(name=est["cluster"])), lambda g: g,
          timeout_s=_CLUSTER_DELETE_DEADLINE_S, interval_s=2.0, description="cluster deleted")


def _teardown_role(ctx, est: dict) -> None:
    """Detach the cluster policy and delete the role; only NoSuchEntity is tolerated."""
    if not est.get("role"):
        return
    iam = ctx.client("iam")
    for fn in (lambda: iam.detach_role_policy(RoleName=est["role"], PolicyArn=_EKS_CLUSTER_POLICY),
               lambda: iam.delete_role(RoleName=est["role"])):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _teardown_network(ctx, est: dict) -> None:
    """Delete the subnets, then the VPC, in one 600 s window for the cluster's ENIs to release."""
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 600
    for sub in est.get("subnets", []):
        _ec2_delete(lambda s=sub: ec2.delete_subnet(SubnetId=s), deadline)
    if est.get("vpc"):
        _ec2_delete(lambda: ec2.delete_vpc(VpcId=est["vpc"]), deadline)


def _gone(fn) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _ec2_delete(fn, deadline: float) -> None:
    """Delete, retrying only DependencyViolation (the cluster's ENIs release after it is gone)."""
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
