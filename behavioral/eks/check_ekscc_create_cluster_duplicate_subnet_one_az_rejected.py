"""ekscc-create-cluster-duplicate-subnet-one-az-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ekscc-create-cluster-duplicate-subnet-one-az-rejected"
GROUP = "negative-boundary"
SERVICES = ["eks"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster counts distinct AZs, not list length: two entries naming the same subnet
    resolve to one AZ and are refused exactly like a single subnet, while the identical shape
    spanning two distinct AZs is accepted.
    """
    eks = ctx.client("eks")
    subnets = _supported_subnets(ctx)
    role_arn = _role(ctx)

    good = ctx.unique_name("sim2real-ekscc-")
    _create_retrying_propagation(lambda: _cluster(ctx, eks, good, role_arn, subnets))
    described = eks.describe_cluster(name=good)["cluster"]
    assert described["resourcesVpcConfig"]["subnetIds"] == subnets, (
        f"the created cluster's subnetIds {described['resourcesVpcConfig']['subnetIds']!r} do "
        f"not match the requested {subnets!r}")

    bad = ctx.unique_name("sim2real-ekscc-")
    one_az = [subnets[0], subnets[0]]
    code, message = _error(lambda: _cluster(ctx, eks, bad, role_arn, one_az))
    assert code == "InvalidParameterException", (
        f"two subnet entries resolving to one AZ: CreateCluster must refuse with "
        f"InvalidParameterException; got {code!r}: {message!r}")
    assert message == "Subnets specified must be in at least two different AZs", (
        f"expected the two-AZ rejection message, got {message!r}")

    gone, gone_message = _absent(lambda: eks.describe_cluster(name=bad))
    assert gone == "ResourceNotFoundException", (
        f"the refused create must leave no cluster {bad!r}; describe returned {gone!r}: "
        f"{gone_message!r}")
    assert gone_message == f"No cluster found for name: {bad}.", (
        f"expected the not-found message naming {bad!r}, got {gone_message!r}")


#: The managed policy the created EKS service role needs.
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: The Kubernetes version this check pins.
_K8S_VERSION = "1.33"
#: Bounded wait for a deleted cluster to stop describing. A cluster deleted while CREATING is gone
#: in ~20 s; an ACTIVE one takes minutes, so the bound is sized for the latter.
_GONE_DEADLINE_S = 900
#: Zones where EKS refuses to place a control plane, by AZ ID (AZ names map to physical zones
#: differently in each account).
_BAD_AZ_IDS = {"use1-az3", "usw2-az4", "cac1-az3"}
#: Substrings marking an error as IAM role propagation lag rather than the rejection under test.
_PROPAGATION_HINTS = ("role", "propagat", "assume")


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call SUCCEEDED with {result!r}; real AWS rejects it")


def _absent(fn) -> tuple[str, str]:
    """(code, message) fn() raises, or a success sentinel — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "<succeeded>", repr(result)


def _create_retrying_propagation(fn, *, timeout_s: float = 180.0, interval_s: float = 10.0):
    """Call fn(), retrying only while the error looks like IAM role propagation lag."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "").lower()
            if time.monotonic() < deadline and any(h in message for h in _PROPAGATION_HINTS):
                time.sleep(interval_s)
                continue
            raise


def _supported_subnets(ctx) -> list[str]:
    """Two subnet ids from ctx.network(), one per AZ ID, excluding AZs EKS does not support."""
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(
        Filters=[{"Name": "subnet-id", "Values": ctx.network().subnet_ids}]
    )["Subnets"]
    by_az: dict[str, str] = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        if sn["AvailabilityZoneId"] not in _BAD_AZ_IDS:
            by_az.setdefault(sn["AvailabilityZoneId"], sn["SubnetId"])
    assert len(by_az) >= 2, f"ctx.network() has no >=2 EKS-supported AZs: {by_az!r}"
    return list(by_az.values())[:2]


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _role(ctx, *, service: str = "eks.amazonaws.com") -> str:
    """A tagged cluster service role of our own, trusted for `service` and carrying the cluster policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ekscc-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(service),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY), "NoSuchEntity"))
    return arn


def _cluster(ctx, eks, name: str, role_arn: str, subnets: list[str]) -> dict:
    """create_cluster with the teardown registered BEFORE the create; returns the created cluster."""
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    return eks.create_cluster(name=name, version=_K8S_VERSION, roleArn=role_arn,
                              resourcesVpcConfig={"subnetIds": subnets},
                              tags={"sim2real": CHECK})["cluster"]


def _drop_cluster(eks, name: str) -> None:
    """Delete the cluster and wait until it no longer describes; raises if it never converges.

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
                return
            if code == "InvalidParameterException":
                return  # the name never passed validation, so there is no cluster
            if code != "ResourceInUseException" or time.monotonic() > deadline:
                raise
        time.sleep(10)
    while time.monotonic() < deadline:
        if _absent(lambda: eks.describe_cluster(name=name))[0] == "ResourceNotFoundException":
            return
        time.sleep(10)
    raise AssertionError(f"eks cluster {name} still describes {_GONE_DEADLINE_S}s after delete")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
