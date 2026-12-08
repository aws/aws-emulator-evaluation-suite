"""certificate-authority-list-item-agrees-with-describe."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "certificate-authority-list-item-agrees-with-describe"
GROUP = "representation"
SERVICES = ["eks"]

_CLUSTER_POLICY = "AmazonEKSClusterPolicy"
_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_SUMMARY_FIELDS = (
    "id", "signingStatus", "distributionStatus", "createdAt", "createdBy", "activatedAt", "activatedBy",
)


def _left(ctx, cap_s: float) -> float:
    """cap_s, shortened to the runner's remaining time less a margin."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - 10.0))


def _poll(read, done, what: str, cap_s: float, ctx):
    """Read until done(value) holds, backing off from 2 s to 30 s; raise when the window ends."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not hold before the wait ended; last read {value!r}")
        time.sleep(pause)
        pause = min(30.0, pause * 1.5)


def _two_subnets(ctx) -> list[str]:
    """Two of the run network's subnets, in distinct Availability Zones EKS places control planes in."""
    ec2 = ctx.client("ec2")
    subnets = ec2.describe_subnets(SubnetIds=list(ctx.network().subnet_ids))["Subnets"]
    by_zone: dict[str, str] = {}
    for sn in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        if sn["AvailabilityZoneId"] not in _UNSUPPORTED_AZ_IDS:
            by_zone.setdefault(sn["AvailabilityZoneId"], sn["SubnetId"])
    if len(by_zone) < 2:
        raise AssertionError(f"the run network offers {len(by_zone)} usable zones; a cluster needs two")
    return list(by_zone.values())[:2]


def _cluster_role(ctx) -> str:
    """A role the EKS service may assume, carrying the canonical cluster policy; deleted last."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eksca-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    policy_arn = arn.split(":iam::")[0] + ":iam::aws:policy/" + _CLUSTER_POLICY

    def _drop_role() -> None:
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=policy_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
    return arn


def _delete_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster and wait until DescribeCluster no longer finds it."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def _gone() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(_gone, bool, f"cluster {name} deletion", 1200.0, ctx)


def _active_cluster(ctx, eks) -> str:
    """Create a cluster of the check's own, register its delete, and wait until it is ACTIVE."""
    role_arn = _cluster_role(ctx)
    subnets = _two_subnets(ctx)
    name = ctx.unique_name("sim2real-eksca-")
    pause = 2.0
    for attempt in range(10):
        try:
            created = eks.create_cluster(name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets})
            break
        except ClientError as exc:
            # A role created a moment ago may not yet be assumable by EKS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(20.0, pause * 2)
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}",
        created["cluster"]["arn"],
    ), f"CreateCluster returned an ARN of an unexpected shape: {created['cluster']['arn']!r}"
    final = _poll(
        lambda: eks.describe_cluster(name=name)["cluster"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        f"cluster {name} reaching a terminal status",
        1500.0,
        ctx,
    )
    assert final == "ACTIVE", f"cluster {name} ended {final!r}, expected ACTIVE"
    return name


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """Every certificate authority ListCertificateAuthorities returns for a new cluster carries
    the same summary fields, with the same values, as DescribeCertificateAuthority for its id."""
    eks = ctx.client("eks")
    cluster = _active_cluster(ctx, eks)

    listed = eks.list_certificate_authorities(clusterName=cluster)["certificateAuthorities"]
    assert len(listed) == 1, f"a new cluster lists {len(listed)} certificate authorities, expected its one signer"
    item = listed[0]
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", item["id"]), f"unexpected CA id shape {item['id']!r}"
    assert item["signingStatus"] == "IN_USE", f"the cluster's only CA lists as {item['signingStatus']!r}"

    described = eks.describe_certificate_authority(clusterName=cluster, certificateAuthorityId=item["id"])[
        "certificateAuthority"
    ]
    for field in _SUMMARY_FIELDS:
        assert field in item, f"the IN_USE CA's list item carries no {field!r}: keys {sorted(item)}"
        assert field in described, f"DescribeCertificateAuthority carries no {field!r}: keys {sorted(described)}"
        assert item[field] == described[field], (
            f"{field!r} lists as {item[field]!r} but describes as {described[field]!r}"
        )

    paged = eks.list_certificate_authorities(clusterName=cluster, maxResults=1)
    assert [ca["id"] for ca in paged["certificateAuthorities"]] == [item["id"]], (
        "a one-item page names a different CA than the unpaged list"
    )
    assert not paged.get("nextToken"), "a one-item page of a one-CA cluster still offers a nextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
