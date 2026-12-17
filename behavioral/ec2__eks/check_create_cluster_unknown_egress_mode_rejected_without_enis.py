"""create-cluster-unknown-egress-mode-rejected-without-enis."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-unknown-egress-mode-rejected-without-enis"
GROUP = "negative-boundary"
SERVICES = ["ec2", "eks"]

_NET = "10.65.0.0/16"
_SUBNET_CIDRS = ("10.65.1.0/24", "10.65.2.0/24")
_EKS_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_UNKNOWN_MODE = "CUSTOMER_MANAGED"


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call()`` is refused with; an accepted call raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s; raises naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _status(eks, name: str):
    """The cluster's status, or None once DescribeCluster answers not-found."""
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_cluster(eks, name: str, budget_s: float = 1200.0) -> None:
    """Delete the cluster once it has left CREATING, then read until it no longer exists."""
    state = _poll(lambda: _status(eks, name), lambda st: st != "CREATING",
                  f"cluster {name} leaving CREATING", budget_s)
    if state is None:
        return
    if state != "DELETING":
        try:
            eks.delete_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _poll(lambda: _status(eks, name), lambda st: st is None, f"cluster {name} deletion", budget_s)


def _retry_dependency(delete, not_found: str, budget_s: float = 900.0):
    """A cleanup deleting a network resource, waiting out DependencyViolation while ENIs drain."""

    def run_delete() -> None:
        deadline = time.monotonic() + budget_s
        pause = 2.0
        for _ in range(40):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        raise AssertionError(f"delete still held by a dependency after {budget_s:.0f}s")

    return run_delete


def _enis(ec2, subnet_ids: list[str], description: str | None = None) -> list[dict]:
    """Network interfaces in the subnets, optionally only those with the given description."""
    filters = [{"Name": "subnet-id", "Values": subnet_ids}]
    if description is not None:
        filters.append({"Name": "description", "Values": [description]})
    pages = ec2.get_paginator("describe_network_interfaces").paginate(Filters=filters)
    return [ni for page in pages for ni in page["NetworkInterfaces"]]


def _cluster_names(eks) -> list[str]:
    return [n for page in eks.get_paginator("list_clusters").paginate() for n in page["clusters"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """CreateCluster with an egress mode outside the enum is refused with no cluster and no ENI in
    the subnets; the identical request with AWS_MANAGED is accepted and places ENIs there.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/control-plane-egress.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-egm-")

    def _spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind,
                 "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]

    zones = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"a cluster needs subnets in two zones; the region offers {zones!r}"
    vpc_id = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned a malformed id {vpc_id!r}"
    subnet_ids = []
    for zone, cidr in zip(zones[:2], _SUBNET_CIDRS):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZoneId=zone,
                                TagSpecifications=_spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_retry_dependency(lambda s=sid: ec2.delete_subnet(SubnetId=s),
                                         "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), (
            f"CreateSubnet returned a malformed id {sid!r}")
        subnet_ids.append(sid)
    seen = ec2.describe_subnets(SubnetIds=subnet_ids)["Subnets"]
    assert sorted((s["SubnetId"], s["State"]) for s in seen) == sorted(
        (s, "available") for s in subnet_ids), f"both subnets should be available; got {seen!r}"

    role_arn = iam.create_role(
        RoleName=label,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                           "Action": ["sts:AssumeRole", "sts:TagSession"]}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    role_pattern = rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(label)}"
    assert re.fullmatch(role_pattern, role_arn), (
        f"CreateRole should return the role's own ARN; got {role_arn!r}")
    iam.attach_role_policy(RoleName=label, PolicyArn=_EKS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=label, PolicyArn=_EKS_POLICY), "NoSuchEntity"))

    left = ctx.time_left()
    left = 1700.0 if left is None else left
    ctx.on_cleanup(lambda: _remove_cluster(eks, label))

    def _create(mode: str):
        return eks.create_cluster(
            name=label, roleArn=role_arn,
            resourcesVpcConfig={"subnetIds": subnet_ids, "controlPlaneEgressMode": mode},
            tags={"sim2real": CHECK})

    refused = _refusal(lambda: _create(_UNKNOWN_MODE))
    want = ("InvalidParameterException",
            f'Invalid controlPlaneEgressMode "{_UNKNOWN_MODE}" specified. '
            'Valid options are "AWS_MANAGED" and "CUSTOMER_ROUTED"')
    assert refused == want, f"an unknown egress mode should be refused with {want!r}; got {refused!r}"

    absent = _refusal(lambda: eks.describe_cluster(name=label))
    want_absent = ("ResourceNotFoundException", f"No cluster found for name: {label}.")
    assert absent == want_absent, f"the refused create should leave no cluster; got {absent!r}"
    assert label not in _cluster_names(eks), "the refused create should not list a cluster"
    stray = _enis(ec2, subnet_ids)
    assert stray == [], f"the refused create should place no ENI in the subnets; got {len(stray)}"

    # Legal neighbour: the identical request with the documented default mode is accepted.
    created = None
    for attempt in range(8):
        try:
            created = _create("AWS_MANAGED")["cluster"]
            break
        except ClientError as exc:
            # A role this new may not be assumable by EKS yet.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    assert created is not None, "CreateCluster with AWS_MANAGED never returned a cluster"
    assert (created["name"], created["status"]) == (label, "CREATING"), (
        f"the accepted create should return the cluster CREATING; got {created!r}")
    mode = created["resourcesVpcConfig"].get("controlPlaneEgressMode")
    assert mode == "AWS_MANAGED", f"the accepted create should keep AWS_MANAGED; got {mode!r}"
    assert label in _cluster_names(eks), "the accepted create should list the cluster"
    placed = _poll(lambda: _enis(ec2, subnet_ids, f"Amazon EKS {label}"), bool,
                   f"control plane ENIs for {label}", max(60.0, min(900.0, left - 900.0)))
    assert {ni["SubnetId"] for ni in placed} <= set(subnet_ids), (
        f"the cluster's ENIs should sit in its subnets; got {[ni['SubnetId'] for ni in placed]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
