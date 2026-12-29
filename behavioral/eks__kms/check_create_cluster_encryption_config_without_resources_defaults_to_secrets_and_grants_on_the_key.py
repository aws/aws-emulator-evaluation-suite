"""create-cluster-encryption-config-without-resources-defaults-to-secrets-and-grants-on-the-key."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-encryption-config-without-resources-defaults-to-secrets-and-grants-on-the-key"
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
    vpc = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _delete_while(lambda: ec2.delete_vpc(VpcId=v), "DependencyViolation"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.93.{i * 32}.0/19", AvailabilityZoneId=zone,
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


def _create(eks, **kw) -> dict:
    """CreateCluster, retrying only while a new role is not yet assumable by EKS."""
    pause = 2.0
    for attempt in range(10):
        try:
            return eks.create_cluster(**kw)["cluster"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "assume" not in err["Message"] \
                    or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """A CreateCluster encryptionConfig naming only a KMS key is accepted with resources defaulted
    to ["secrets"], and EKS places a grant named for the cluster on that customer key, to the EKS
    service principal.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html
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
    before = kms.list_grants(KeyId=key_arn)["Grants"]
    assert before == [], f"a key this check just made already holds {len(before)} grant(s)"

    _vpc, subnets = _network(ctx, ec2)
    role = _cluster_role(ctx)
    name = ctx.unique_name("sim2real-xsvc-enc-")
    want = [{"resources": ["secrets"], "provider": {"keyArn": key_arn}}]

    ctx.on_cleanup(lambda n=name: _drop(eks, n))
    made = _create(eks, name=name, roleArn=role, resourcesVpcConfig={"subnetIds": subnets},
                   encryptionConfig=[{"provider": {"keyArn": key_arn}}],
                   tags={"sim2real": CHECK})
    assert made.get("encryptionConfig") == want, (
        f"CreateCluster answered encryptionConfig {made.get('encryptionConfig')!r}, want {want!r}")
    read = eks.describe_cluster(name=name)["cluster"].get("encryptionConfig")
    assert read == want, f"DescribeCluster encryptionConfig is {read!r}, want {want!r}"

    grant_name = f"eks-grant-{name}"
    grants = _until(lambda: kms.list_grants(KeyId=key_arn)["Grants"],
                    lambda g: any(x.get("Name") == grant_name for x in g),
                    what="the grant named for the cluster on its key", limit_s=300.0)
    mine = [g for g in grants if g.get("Name") == grant_name]
    assert len(mine) == 1, f"{len(mine)} grants on the key carry the cluster's grant name"
    grant = mine[0]
    service = f"eks.{ctx.region}.amazonaws.com"
    principals = (grant.get("GranteePrincipal"), grant.get("RetiringPrincipal"))
    assert principals == (service, service), (
        f"grantee and retiring principals are {principals!r}, want the EKS service principal")
    ops = set(grant.get("Operations", []))
    assert {"Encrypt", "Decrypt"} <= ops, f"the cluster's grant allows {sorted(ops)!r}"
    context = grant.get("Constraints", {}).get("EncryptionContextEquals", {})
    assert set(context) == {"aws:eks:context"}, (
        f"the grant's encryption-context constraint keys are {sorted(context)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
