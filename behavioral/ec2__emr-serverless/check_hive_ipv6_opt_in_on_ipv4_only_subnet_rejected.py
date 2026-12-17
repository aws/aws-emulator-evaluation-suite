"""hive-ipv6-opt-in-on-ipv4-only-subnet-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hive-ipv6-opt-in-on-ipv4-only-subnet-rejected"
GROUP = "network-addressing"
SERVICES = ["ec2", "emr-serverless"]

_RELEASE = "emr-7.13.0"
_OPT_IN = "hive.emr-serverless.networking.ipv6.enabled"
_EC2_ID = "[0-9a-f]{8}(?:[0-9a-f]{9})?"
_NO_IPV6 = (
    "IPv6 networking is enabled but one or more specified subnets do not support IPv6. "
    "All subnets must support IPv6 when IPv6 networking is configured."
)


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _until(read, done, what: str, budget_s: float = 120.0):
    """Poll ``read()`` every 2 s until ``done`` accepts it; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _retire(emrs, app_id: str) -> None:
    """Delete one application and wait until it reads TERMINATED or gone."""
    emrs.delete_application(applicationId=app_id)

    def state():
        try:
            return emrs.get_application(applicationId=app_id)["application"]["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "TERMINATED"
            raise

    _until(state, lambda s: s == "TERMINATED", f"termination of application {app_id}")


def _network(ctx, ec2, label: str):
    """A dual-stack VPC holding one dual-stack subnet, one IPv4-only subnet and a group."""
    tagged = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]
    vpc = ec2.create_vpc(CidrBlock="10.52.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                         TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(f"vpc-{_EC2_ID}", vpc), f"CreateVpc returned id {vpc!r}"
    block = _until(
        lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", []),
        lambda rows: any(r["Ipv6CidrBlockState"]["State"] == "associated" for r in rows),
        "the VPC's Amazon-provided IPv6 block",
    )
    v6 = next(r["Ipv6CidrBlock"] for r in block if r["Ipv6CidrBlockState"]["State"] == "associated")
    assert v6.endswith("00::/56"), f"the VPC's IPv6 block {v6!r} is not a /56"
    first64 = v6[: -len("00::/56")] + "00::/64"
    dual = ec2.create_subnet(VpcId=vpc, CidrBlock="10.52.10.0/24", Ipv6CidrBlock=first64,
                             TagSpecifications=tagged("subnet"))["Subnet"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=dual["SubnetId"]),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(f"subnet-{_EC2_ID}", dual["SubnetId"]), (
        f"CreateSubnet returned id {dual['SubnetId']!r}"
    )
    plain = ec2.create_subnet(VpcId=vpc, CidrBlock="10.52.20.0/24",
                              TagSpecifications=tagged("subnet"))["Subnet"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=plain["SubnetId"]),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(f"subnet-{_EC2_ID}", plain["SubnetId"]), (
        f"CreateSubnet returned id {plain['SubnetId']!r}"
    )
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-hive-sg-"), VpcId=vpc,
        Description="sim2real Hive application workers", TagSpecifications=tagged("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(f"sg-{_EC2_ID}", group), f"CreateSecurityGroup returned id {group!r}"
    return dual, plain, group, first64


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A Hive application that opts in to IPv6 is refused when any subnet it names has no IPv6
    block, while the same opt-in on a dual-stack subnet and the same subnet without it are created.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/ipv6-subnets.html
    """
    ec2 = ctx.client("ec2")
    emrs = ctx.client("emr-serverless")
    s3 = ctx.client("s3")

    dual, plain, group, first64 = _network(ctx, ec2, CHECK)
    seen = {s["SubnetId"]: s for s in ec2.describe_subnets(
        SubnetIds=[dual["SubnetId"], plain["SubnetId"]])["Subnets"]}
    dual_v6 = [a["Ipv6CidrBlock"] for a in seen[dual["SubnetId"]].get("Ipv6CidrBlockAssociationSet", [])]
    plain_v6 = seen[plain["SubnetId"]].get("Ipv6CidrBlockAssociationSet", [])
    assert dual_v6 == [first64], f"the dual-stack subnet reads IPv6 blocks {dual_v6!r}"
    assert plain_v6 == [], f"the IPv4-only subnet reads IPv6 associations {plain_v6!r}"

    bucket = ctx.unique_name("sim2real-xsvc-hive-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    paths = {"hive.exec.scratchdir": f"s3://{bucket}/scratch",
             "hive.metastore.warehouse.dir": f"s3://{bucket}/warehouse"}
    opted = [{"classification": "hive-site", "properties": {**paths, _OPT_IN: "true"}}]
    plain_cfg = [{"classification": "hive-site", "properties": dict(paths)}]

    def create(name, subnets, runtime):
        return emrs.create_application(
            name=name, releaseLabel=_RELEASE, type="HIVE",
            clientToken=ctx.unique_name("sim2real-tok-"), runtimeConfiguration=runtime,
            networkConfiguration={"subnetIds": subnets, "securityGroupIds": [group]},
            tags={"sim2real": CHECK},
        )

    good_name = ctx.unique_name("sim2real-xsvc-hive-v6-")
    good = create(good_name, [dual["SubnetId"]], opted)["applicationId"]
    ctx.on_cleanup(_teardown(lambda: _retire(emrs, good), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-z]{1,64}", good), f"CreateApplication returned id {good!r}"
    twin_name = ctx.unique_name("sim2real-xsvc-hive-v4-")
    twin = create(twin_name, [plain["SubnetId"]], plain_cfg)["applicationId"]
    ctx.on_cleanup(_teardown(lambda: _retire(emrs, twin), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-z]{1,64}", twin), f"CreateApplication returned id {twin!r}"

    for app_id, subnet, runtime in ((good, dual["SubnetId"], opted),
                                    (twin, plain["SubnetId"], plain_cfg)):
        app = _until(lambda a=app_id: emrs.get_application(applicationId=a)["application"],
                     lambda a: a["state"] != "CREATING", f"application {app_id} leaving CREATING")
        assert app["state"] == "CREATED", f"application on {subnet} settled in {app['state']!r}"
        assert app["networkConfiguration"] == {"subnetIds": [subnet], "securityGroupIds": [group]}, (
            f"application on {subnet} reads network {app['networkConfiguration']!r}"
        )
        assert app["runtimeConfiguration"] == runtime, (
            f"application on {subnet} reads runtime configuration {app['runtimeConfiguration']!r}"
        )

    refused_name = ctx.unique_name("sim2real-xsvc-hive-bad-")
    got = _refusal(lambda: create(refused_name, [plain["SubnetId"]], opted))
    assert got == ("ValidationException", _NO_IPV6), (
        f"the opt-in on an IPv4-only subnet was refused as {got!r}"
    )
    mixed = _refusal(lambda: create(refused_name, [dual["SubnetId"], plain["SubnetId"]], opted))
    assert mixed == ("ValidationException", _NO_IPV6), (
        f"the opt-in on a dual-stack plus an IPv4-only subnet was refused as {mixed!r}"
    )

    names = _until(
        lambda: {a["name"]: a["id"] for page in emrs.get_paginator("list_applications").paginate()
                 for a in page["applications"]},
        lambda n: good_name in n and twin_name in n, "both created applications listed",
    )
    assert refused_name not in names, (
        f"a refused request still left an application listed as {names[refused_name]!r}"
    )
    assert names.get(good_name) == good and names.get(twin_name) == twin, (
        f"the two created applications list as {names.get(good_name)!r} and {names.get(twin_name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
