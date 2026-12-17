"""associate-access-policy-on-ec2-linux-entry-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-access-policy-on-ec2-linux-entry-rejected"
GROUP = "access-entries"
SERVICES = ["eks"]

_CONTROL_PLANE_POLICY = "AmazonEKSClusterPolicy"
# Zone ids EKS does not place a control plane in; a subnet there is refused at CreateCluster.
_NO_CONTROL_PLANE_ZONES = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_VIEW_POLICY = "AmazonEKSViewPolicy"
_EXPECTED_MESSAGE = 'This operation can only be performed on Access Entries with a type of "STANDARD".'



def _wait_for(ctx, read, ok, label: str, cap_s: float):
    """Read until ok(value); pauses grow from 2 s; raises once cap_s (or the run budget) is spent."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {label}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _drop(fn, *gone_codes: str):
    """Teardown running fn(); only the resource's own not-found codes count as already gone."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return undo


def _role(ctx, prefix: str, service: str, managed: str | None = None) -> str:
    """A role of the check's own that ``service`` may assume; deleted in teardown."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if managed:
        partition = arn.split(":")[1]
        policy = f"arn:{partition}:iam::aws:policy/{managed}"
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_drop(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _control_plane_subnets(ctx) -> list[str]:
    """Two shared-network subnets in distinct zones that can hold an EKS control plane."""
    rows = ctx.client("ec2").describe_subnets(SubnetIds=list(ctx.network().subnet_ids))["Subnets"]
    picked: dict[str, str] = {}
    for row in sorted(rows, key=lambda r: r["AvailabilityZoneId"]):
        if row["AvailabilityZoneId"] not in _NO_CONTROL_PLANE_ZONES:
            picked.setdefault(row["AvailabilityZoneId"], row["SubnetId"])
    assert len(picked) >= 2, f"need two usable zones for a control plane, the network has {sorted(picked)!r}"
    return sorted(picked.values())[:2]


def _remove_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster, then wait until DescribeCluster answers not-found."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def present() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _wait_for(ctx, present, lambda p: not p, f"cluster {name} to be deleted", 1200.0)


def _api_mode_cluster(ctx, eks) -> str:
    """An ACTIVE cluster of the check's own that authenticates through access entries only."""
    role_arn = _role(ctx, "sim2real-eksap-cp-", "eks.amazonaws.com", _CONTROL_PLANE_POLICY)
    subnets = _control_plane_subnets(ctx)
    name = ctx.unique_name("sim2real-eksap-")
    for attempt in range(8):
        try:
            eks.create_cluster(name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets},
                               accessConfig={"authenticationMode": "API"}, tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # EKS may not yet be able to assume a role created moments ago.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(2.0 * 2 ** attempt)
    ctx.on_cleanup(lambda: _remove_cluster(ctx, eks, name))
    status = _wait_for(ctx, lambda: eks.describe_cluster(name=name)["cluster"]["status"],
                       lambda s: s in ("ACTIVE", "FAILED"), f"cluster {name} to settle", 1500.0)
    assert status == "ACTIVE", f"cluster {name} settled {status!r}, expected ACTIVE"
    return name


def _entry(eks, cluster: str, principal: str) -> dict:
    return eks.describe_access_entry(clusterName=cluster, principalArn=principal)["accessEntry"]


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises, naming what came back."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {accepted!r}")


def _admit(ctx, eks, cluster: str, principal: str, kind: str) -> dict:
    """Create an access entry of ``kind`` and register its delete."""
    for attempt in range(8):
        try:
            made = eks.create_access_entry(clusterName=cluster, principalArn=principal, type=kind,
                                           tags={"sim2real": CHECK})["accessEntry"]
            break
        except ClientError as exc:
            # A just-created role may not be visible to EKS yet.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(2.0 * 2 ** attempt)
    ctx.on_cleanup(_drop(lambda: eks.delete_access_entry(clusterName=cluster, principalArn=principal),
                         "ResourceNotFoundException"))
    return made


def _attached(eks, cluster: str, principal: str) -> list[str]:
    """Every access policy ARN associated with the entry, across pages."""
    arns: list[str] = []
    kwargs = {"clusterName": cluster, "principalArn": principal}
    while True:
        page = eks.list_associated_access_policies(**kwargs)
        arns.extend(p["policyArn"] for p in page["associatedAccessPolicies"])
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """AssociateAccessPolicy refuses an EC2_LINUX entry and attaches nothing to it, while the same
    cluster-scoped view policy attaches to a STANDARD entry on the same cluster."""
    eks = ctx.client("eks")
    cluster = _api_mode_cluster(ctx, eks)
    node_principal = _role(ctx, "sim2real-eksap-node-", "ec2.amazonaws.com")
    user_principal = _role(ctx, "sim2real-eksap-user-", "ec2.amazonaws.com")
    node = _admit(ctx, eks, cluster, node_principal, "EC2_LINUX")
    _admit(ctx, eks, cluster, user_principal, "STANDARD")
    partition = node["accessEntryArn"].split(":")[1]
    policy = f"arn:{partition}:eks::aws:cluster-access-policy/{_VIEW_POLICY}"
    scope = {"type": "cluster"}

    granted = eks.associate_access_policy(clusterName=cluster, principalArn=user_principal,
                                          policyArn=policy, accessScope=scope)
    assert granted["associatedAccessPolicy"]["policyArn"] == policy, f"the STANDARD association returned {granted!r}"
    ctx.on_cleanup(_drop(lambda: eks.disassociate_access_policy(clusterName=cluster, principalArn=user_principal,
                                                                policyArn=policy), "ResourceNotFoundException"))
    assert _attached(eks, cluster, user_principal) == [policy], "the STANDARD entry does not list the view policy"

    got = _refusal(lambda: eks.associate_access_policy(clusterName=cluster, principalArn=node_principal,
                                                       policyArn=policy, accessScope=scope))
    assert got == ("InvalidParameterException", _EXPECTED_MESSAGE), (
        f"the EC2_LINUX association was refused {got!r}, expected InvalidParameterException {_EXPECTED_MESSAGE!r}")

    listed = _attached(eks, cluster, node_principal)
    assert listed == [], f"after the refused association the EC2_LINUX entry lists {listed!r}"
    after = _entry(eks, cluster, node_principal)
    assert after["kubernetesGroups"] == ["system:nodes"] and after["modifiedAt"] == node["modifiedAt"], (
        f"the refused association changed the EC2_LINUX entry: groups {after['kubernetesGroups']!r}, "
        f"modifiedAt {after['modifiedAt']!r} from {node['modifiedAt']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
