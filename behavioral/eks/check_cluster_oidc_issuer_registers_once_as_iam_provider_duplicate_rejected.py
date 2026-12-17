"""cluster-oidc-issuer-registers-once-as-iam-provider-duplicate-rejected."""
from __future__ import annotations

import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-oidc-issuer-registers-once-as-iam-provider-duplicate-rejected"
GROUP = "identity"
SERVICES = ["eks"]

_CLUSTER_POLICY_ARN_TAIL = ":iam::aws:policy/AmazonEKSClusterPolicy"
# Zone ids where EKS does not place a cluster control plane (EKS User Guide, network requirements).
_UNSUPPORTED_ZONE_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_AUDIENCE = "sts.amazonaws.com"
_ISSUER_PATH = re.compile(r"/id/[0-9A-F]{32}")
_MASK_URL = re.compile(r"(?<=the URL )https://\S+(?= already exists\.)")
_MASK_PROVIDER_ARN = re.compile(r"(?<=for arn )arn:[a-z-]+:iam::[0-9]{12}:oidc-provider/\S+$")
# The name masks with the trailing period, which DescribeCluster sends on some answers only.
_MASK_CLUSTER_NAME = re.compile(r"(?<=for name: )[^\s.]+\.?$")


def _refusal(fn):
    """The (code, HTTP status, message) ``fn`` is refused with; a success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _masked(refusal, pattern: re.Pattern, mask: str):
    """The refusal with the run-specific part of its message replaced by ``mask``."""
    code, status, message = refusal
    return code, status, pattern.sub(mask, message, count=1)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float, floor_s: float = 30.0) -> float:
    """A monotonic deadline of ``want_s``, held inside what the runner leaves the check."""
    left = ctx.time_left()
    if left is not None:
        want_s = min(want_s, max(floor_s, left - 60.0))
    return time.monotonic() + want_s


def _poll(read, done, what: str, until: float):
    """Read until ``done(value)``, backing off from 2 s to 30 s; raises at the deadline."""
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= until:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(30.0, pause * 1.5)


def _cluster_status(eks, name: str) -> str:
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_cluster_and_wait(ctx, eks, name: str) -> None:
    """Delete the cluster once it leaves CREATING, then wait until it reads not found."""
    until = _deadline(ctx, 1200.0)
    status = _poll(lambda: _cluster_status(eks, name), lambda s: s != "CREATING",
                   f"cluster {name} to leave CREATING", until)
    if status == "GONE":
        return
    if status != "DELETING":
        try:
            eks.delete_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(lambda: _cluster_status(eks, name), lambda s: s == "GONE",
          f"cluster {name} to read not found", until)


def _delete_role(iam, name: str, policy_arn: str) -> None:
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _cluster_subnets(ctx, ec2) -> list[str]:
    """Two shared-network subnets in distinct zones that can hold an EKS control plane."""
    net = ctx.network()
    zones = ec2.describe_availability_zones(ZoneNames=list(net.availability_zones))
    zone_id = {z["ZoneName"]: z["ZoneId"] for z in zones["AvailabilityZones"]}
    usable = [net.subnets[z] for z in net.availability_zones
              if zone_id.get(z) not in _UNSUPPORTED_ZONE_IDS]
    assert len(usable) >= 2, f"need two EKS-capable zones, the network offers {zone_id!r}"
    return usable[:2]


def _create_cluster(eks, name: str, role_arn: str, subnets: list[str]) -> None:
    """CreateCluster, retried while EKS cannot yet assume the brand-new role."""
    for attempt in range(8):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnets, "endpointPublicAccess": False,
                                    "endpointPrivateAccess": True},
                accessConfig={"authenticationMode": "API",
                              "bootstrapClusterCreatorAdminPermissions": False},
                tags={"sim2real": "oidc-issuer"},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
        time.sleep(min(20.0, 2.0 * 2 ** attempt))


def _providers_for(iam, suffix: str) -> list[str]:
    listed = iam.list_open_id_connect_providers()["OpenIDConnectProviderList"]
    return sorted(p["Arn"] for p in listed if p["Arn"].endswith("oidc-provider/" + suffix))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """An ACTIVE cluster publishes one stable regional OIDC issuer, /id/ plus 32 upper-case hex;
    IAM keys a provider on it (ARN and Url are its host and path) and refuses a second one.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/enable-iam-roles-for-service-accounts.html
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-oidciss-")
    role_name = ctx.unique_name("sim2real-oidciss-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": "oidc-issuer"}])["Role"]
    partition = role["Arn"].split(":")[1]
    policy_arn = f"arn:{partition}{_CLUSTER_POLICY_ARN_TAIL}"
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role_name, policy_arn), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)

    _create_cluster(eks, name, role["Arn"], _cluster_subnets(ctx, ec2))
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(ctx, eks, name), holds_earlier=True)

    until = _deadline(ctx, 1500.0)
    status = _poll(lambda: _cluster_status(eks, name), lambda s: s in ("ACTIVE", "FAILED", "GONE"),
                   f"cluster {name} to become ACTIVE", until)
    assert status == "ACTIVE", f"cluster {name} settled in {status!r}, not ACTIVE"

    issuers = [eks.describe_cluster(name=name)["cluster"]["identity"]["oidc"]["issuer"]
               for _ in range(3)]
    assert len(set(issuers)) == 1, f"repeated DescribeCluster reads gave issuers {issuers!r}"
    issuer = issuers[0]
    parts = urllib.parse.urlsplit(issuer)
    assert parts.scheme == "https", f"issuer {issuer!r} is not an https URL"
    assert parts.port is None and parts.username is None and not parts.query and not parts.fragment, (
        f"issuer {issuer!r} carries a port, userinfo, query or fragment"
    )
    assert _ISSUER_PATH.fullmatch(parts.path), (
        f"issuer path {parts.path!r} is not /id/ followed by 32 upper-case hex digits"
    )
    eks_host = urllib.parse.urlsplit(eks.meta.endpoint_url).hostname
    assert parts.hostname == f"oidc.{eks_host}", (
        f"issuer host {parts.hostname!r} is not the regional EKS endpoint host {eks_host!r} "
        "under an oidc label"
    )
    host_path = f"{parts.hostname}{parts.path}"

    created = iam.create_open_id_connect_provider(
        Url=issuer, ClientIDList=[_AUDIENCE],
        Tags=[{"Key": "sim2real", "Value": "oidc-issuer"}])
    provider_arn = created["OpenIDConnectProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=provider_arn: iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=arn),
        "NoSuchEntity"))
    want_arn = f"arn:{partition}:iam::{ctx.account}:oidc-provider/{host_path}"
    assert provider_arn == want_arn, f"provider ARN is {provider_arn!r}, expected {want_arn!r}"

    got = iam.get_open_id_connect_provider(OpenIDConnectProviderArn=provider_arn)
    assert got["Url"] == host_path, f"provider Url is {got['Url']!r}, expected {host_path!r}"
    assert got["ClientIDList"] == [_AUDIENCE], f"provider audiences are {got['ClientIDList']!r}"

    dup = _masked(_refusal(lambda: iam.create_open_id_connect_provider(
        Url=issuer, ClientIDList=[_AUDIENCE])), _MASK_URL, "<url>")
    assert dup == ("EntityAlreadyExists", 409,
                   "An OIDC provider with the URL <url> already exists. Review the existing "
                   "providers and resolve the duplicate before trying again."), (
        f"a second provider for the cluster issuer was answered {dup!r}"
    )
    listed = _poll(lambda: _providers_for(iam, host_path), lambda a: provider_arn in a,
                   "the provider to list", _deadline(ctx, 60.0))
    assert listed == [provider_arn], f"after the refused duplicate the issuer lists {listed!r}"

    iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=provider_arn)
    gone = _masked(_refusal(lambda: iam.get_open_id_connect_provider(
        OpenIDConnectProviderArn=provider_arn)), _MASK_PROVIDER_ARN, "<arn>")
    assert gone == ("NoSuchEntity", 404, "OpenIDConnect Provider not found for arn <arn>"), (
        f"reading the deleted provider was answered {gone!r}"
    )
    again = iam.create_open_id_connect_provider(Url=issuer, ClientIDList=[_AUDIENCE],
                                                Tags=[{"Key": "sim2real", "Value": "oidc-issuer"}])
    assert again["OpenIDConnectProviderArn"] == provider_arn, (
        f"re-registering the issuer minted {again['OpenIDConnectProviderArn']!r}, not {provider_arn!r}"
    )
    later = eks.describe_cluster(name=name)["cluster"]["identity"]["oidc"]["issuer"]
    assert later == issuer, f"the issuer changed to {later!r} after the provider round trip"
    iam.delete_open_id_connect_provider(OpenIDConnectProviderArn=provider_arn)

    _delete_cluster_and_wait(ctx, eks, name)
    missing = _masked(_refusal(lambda: eks.describe_cluster(name=name)),
                      _MASK_CLUSTER_NAME, "<name>")
    assert missing == ("ResourceNotFoundException", 404, "No cluster found for name: <name>"), (
        f"DescribeCluster of the deleted cluster was answered {missing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
