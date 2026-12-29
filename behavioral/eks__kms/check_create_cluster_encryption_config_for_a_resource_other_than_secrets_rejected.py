"""create-cluster-encryption-config-for-a-resource-other-than-secrets-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-encryption-config-for-a-resource-other-than-secrets-rejected"
GROUP = "encryption"
SERVICES = ["eks", "kms"]

_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"


def _gone(fn, code: str):
    """Wrap a delete so only ``code`` (the resource's not-found) counts as already done."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return undo


def _until(read, ok, *, what: str, limit_s: float, step_s: float = 2.0):
    """Read until ``ok(value)``; raise naming ``what`` and the last value when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {limit_s:.0f}s; last read {value!r}")
        time.sleep(step_s)


def _delete_while(fn, busy: str, *, limit_s: float = 600.0) -> None:
    """Delete, waiting while an EKS-owned dependant still holds ``busy``; not-found is done."""
    stop = time.monotonic() + limit_s
    pause = 2.0
    for _ in range(30):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != busy or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"delete still refused with {busy} after 30 attempts")


def _network(ctx, ec2) -> tuple[str, list[str]]:
    """A VPC of this check with one subnet in each of two zones."""
    label = ctx.unique_name("sim2real-xsvc-net-")
    spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]
    zones = sorted(
        z["ZoneId"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two available zones are needed; the region lists {zones!r}"
    vpc = ec2.create_vpc(CidrBlock="10.95.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _delete_while(lambda: ec2.delete_vpc(VpcId=v), "DependencyViolation"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.95.{i * 32}.0/19", AvailabilityZoneId=zone,
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sn: _delete_while(lambda: ec2.delete_subnet(SubnetId=s),
                                                  "DependencyViolation"))
        subnets.append(sn)
    return vpc, subnets


def _cluster_role(ctx) -> str:
    """A role EKS can assume for the control plane, carrying the cluster service policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cp-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN)
    ctx.on_cleanup(_gone(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_POLICY_ARN),
                         "NoSuchEntity"))
    return arn


def _drop(eks, name: str) -> None:
    """Delete the cluster and wait until DescribeCluster answers not-found."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _describe_code(eks, name), lambda c: c == "ResourceNotFoundException",
           what=f"cluster {name} gone", limit_s=900.0, step_s=2.0)


def _describe_code(eks, name: str) -> str:
    try:
        eks.describe_cluster(name=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<present>"


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion at the 7-day minimum; a key already pending counts as done."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, real AWS refuses it: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """An encryptionConfig naming a Kubernetes resource other than secrets is refused with
    InvalidParameterException ahead of the subnet lookup, and leaves no cluster under that name.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_EncryptionConfig.html"""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    key = kms.create_key(Description=f"sim2real {CHECK}",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                        rf"{re.escape(key['KeyId'])}", key_arn), f"key ARN form: {key_arn!r}"

    _vpc, subnets = _network(ctx, ec2)
    role = _cluster_role(ctx)
    name = ctx.unique_name("sim2real-xsvc-enx-")
    ctx.on_cleanup(lambda n=name: _drop(eks, n))

    got = _refusal(lambda: eks.create_cluster(
        name=name, roleArn=role, resourcesVpcConfig={"subnetIds": subnets},
        encryptionConfig=[{"resources": ["configmaps"], "provider": {"keyArn": key_arn}}],
        tags={"sim2real": CHECK}))
    assert got == ("InvalidParameterException", "Invalid k8s resource for encryption"), (
        f"CreateCluster encrypting configmaps answered {got!r}")
    seen = _describe_code(eks, name)
    assert seen == "ResourceNotFoundException", f"DescribeCluster of the refused name gave {seen!r}"

    # The legal neighbour, secrets, passes the encryption check and reaches the subnet lookup.
    absent = "subnet-0123456789abcdef0"
    got = _refusal(lambda: eks.create_cluster(
        name=name, roleArn=role, resourcesVpcConfig={"subnetIds": [subnets[0], absent]},
        encryptionConfig=[{"resources": ["secrets"], "provider": {"keyArn": key_arn}}],
        tags={"sim2real": CHECK}))
    assert got == ("InvalidParameterException", f"The subnet ID '{absent}' does not exist"), (
        f"CreateCluster encrypting secrets with one absent subnet answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
