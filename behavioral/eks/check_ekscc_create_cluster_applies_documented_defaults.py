"""ekscc-create-cluster-applies-documented-defaults."""

from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-applies-documented-defaults"
GROUP = "config-round-trip"
SERVICES = ["eks"]

_LOG_TYPES = ["api", "audit", "authenticator", "controllerManager", "scheduler"]


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster created with only name, version, role and subnets carries every documented default:
    public endpoint access open to 0.0.0.0/0, an out-of-VPC service CIDR, five log types listed
    but disabled, CONFIG_MAP auth, extended support, no deletion protection, its platformVersion."""
    eks = ctx.client("eks")
    _vpc_id, vpc_cidr, subnets = _default_subnets(ctx)
    name = ctx.unique_name("sim2real-ekscc-")
    _cluster(ctx, eks, name, _role(ctx), subnets)
    got = eks.describe_cluster(name=name)["cluster"]

    vpc = got["resourcesVpcConfig"]
    assert vpc["endpointPublicAccess"] is True and vpc["endpointPrivateAccess"] is False, (
        f"default endpoint access is public-only; got public={vpc.get('endpointPublicAccess')!r} "
        f"private={vpc.get('endpointPrivateAccess')!r}")
    assert vpc["publicAccessCidrs"] == ["0.0.0.0/0"], (
        f"default publicAccessCidrs is ['0.0.0.0/0']; got {vpc.get('publicAccessCidrs')!r}")
    assert vpc["securityGroupIds"] == [], (
        f"no extra security groups were declared; got {vpc.get('securityGroupIds')!r}")

    net = got["kubernetesNetworkConfig"]
    assert net["ipFamily"] == "ipv4", f"default ipFamily is ipv4; got {net.get('ipFamily')!r}"
    in_ten = ipaddress.ip_network(vpc_cidr).overlaps(ipaddress.ip_network("10.0.0.0/8"))
    want_cidr = "172.20.0.0/16" if in_ten else "10.100.0.0/16"
    assert net["serviceIpv4Cidr"] == want_cidr, (
        f"VPC {vpc_cidr} -> default service CIDR {want_cidr}; got {net.get('serviceIpv4Cidr')!r}")

    logging = got["logging"]["clusterLogging"]
    assert len(logging) == 1, f"default logging is ONE disabled entry; got {logging!r}"
    assert logging[0]["enabled"] is False, f"control-plane logging defaults off; got {logging!r}"
    assert sorted(logging[0]["types"]) == sorted(_LOG_TYPES), (
        f"the disabled entry lists all five log types {_LOG_TYPES!r}; got {logging[0]['types']!r}")

    assert got["accessConfig"]["authenticationMode"] == "CONFIG_MAP", (
        f"CreateCluster's default authenticationMode is CONFIG_MAP; got {got.get('accessConfig')!r}")
    assert got["upgradePolicy"]["supportType"] == "EXTENDED", (
        f"default upgradePolicy.supportType is EXTENDED; got {got.get('upgradePolicy')!r}")
    assert got["deletionProtection"] is False, (
        f"deletion protection defaults off; got {got.get('deletionProtection')!r}")
    assert got["tags"] == {}, f"no tags were declared; got {got.get('tags')!r}"

    versions = eks.describe_cluster_versions(clusterVersions=[_K8S_VERSION])["clusterVersions"]
    assert len(versions) == 1, f"the catalogue lists {_K8S_VERSION} once; got {versions!r}"
    want_pv = versions[0]["defaultPlatformVersion"]
    assert got["platformVersion"] == want_pv, (
        f"a new {_K8S_VERSION} cluster takes the catalogue's default platform version "
        f"{want_pv!r}; got {got.get('platformVersion')!r}")


# ===== helpers =====
#: The managed policy an EKS cluster service role needs.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version every cluster here is created with.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds — for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com", policy: bool = True) -> str:
    """A cluster service role trusting `service`, plus the cluster policy when `policy` is set.

    Detach is registered after delete so LIFO teardown runs it first.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=name), f"role {name}"))
    if policy:
        iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
        ctx.on_cleanup(lambda: _quiet(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
            f"policy on {name}"))
    return arn


def _default_subnets(ctx) -> tuple[str, str, list[str]]:
    """(VPC id, its CIDR, two subnets in distinct AZs) from the run's shared network.

    Ordered by AZ id so every run picks the same pair.
    """
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert len(vpcs) == 1, f"the task runs in the region's shared network; describe_vpcs found {vpcs!r}"
    vpc = vpcs[0]
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc["VpcId"]]},
        {"Name": "subnet-id", "Values": ctx.network().subnet_ids},
    ])["Subnets"]
    by_az: dict[str, str] = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        by_az.setdefault(sn["AvailabilityZoneId"], sn["SubnetId"])
    assert len(by_az) >= 2, (
        f"the run's shared network {vpc['VpcId']!r} needs shared-network subnets in >= 2 AZs; "
        f"got {by_az!r}")
    return vpc["VpcId"], vpc["CidrBlock"], [by_az[k] for k in sorted(by_az)][:2]


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str], **extra) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster_net(eks, name))
    vpc_config = {"subnetIds": subnets}
    vpc_config.update(extra.pop("vpc_extra", {}))
    return eks.create_cluster(name=name, version=extra.pop("version", _K8S_VERSION),
                              roleArn=role_arn, resourcesVpcConfig=vpc_config,
                              **extra)["cluster"]


def _drop_cluster(eks, name: str) -> bool:
    """Delete the cluster and wait until it no longer describes. True when it is gone.

    EKS accepts DeleteCluster while the cluster is still CREATING, which is what keeps a
    create-and-inspect check cheap. ResourceInUseException (an update in flight) is retried.
    """
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while True:
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return True
            if code == "InvalidParameterException":
                return True  # the name never passed validation, so there is no cluster
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while time.monotonic() < deadline:
        if _absent_code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return True
        time.sleep(2)
    return False


def _drop_cluster_net(eks, name: str) -> None:
    """The on_cleanup slot for _drop_cluster: a cluster left behind raises."""
    if not _drop_cluster(eks, name):
        raise RuntimeError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _quiet(fn, what: str) -> None:
    """Run one teardown call; a not-found counts as done, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" not in code and code != "NoSuchEntity":
            raise RuntimeError(f"{what}: {code}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
