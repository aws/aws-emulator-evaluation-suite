"""update-application-keeps-omitted-ipv6-opt-in-across-subnet-change."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-application-keeps-omitted-ipv6-opt-in-across-subnet-change"
GROUP = "network-addressing"
SERVICES = ["ec2", "emr-serverless"]

_RELEASE = "emr-7.13.0"
_OPT_IN = "hive.emr-serverless.networking.ipv6.enabled"
_EC2_ID = "[0-9a-f]{8}(?:[0-9a-f]{9})?"


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` that ``fn`` is refused with; raise if it is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got an accepted update: {answer!r}")


def _wait(read, ok, what: str, budget_s: float = 120.0):
    """Read every 2 s until ``ok(value)``; raise with the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_app(emrs, app_id: str) -> None:
    """Delete the application and wait for TERMINATED, so its subnets free up after it."""
    emrs.delete_application(applicationId=app_id)

    def read():
        try:
            return emrs.get_application(applicationId=app_id)["application"]["state"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "TERMINATED"
            raise

    _wait(read, lambda s: s == "TERMINATED", "application deletion")


def _subnet(ctx, ec2, vpc: str, cidr: str, v6: str | None) -> str:
    """One tagged subnet, dual-stack when ``v6`` names a /64."""
    extra = {"Ipv6CidrBlock": v6} if v6 else {}
    sid = ec2.create_subnet(
        VpcId=vpc, CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        **extra,
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(f"subnet-{_EC2_ID}", sid), f"CreateSubnet returned id {sid!r}"
    return sid


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateApplication keeps every member it omits: a Hive IPv6 opt-in survives a subnet-only
    update and still makes a move to an IPv4-only subnet refused, leaving the last subnets in place,
    while an application without the opt-in moves to that subnet.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/ipv6-subnets.html
    """
    ec2 = ctx.client("ec2")
    emrs = ctx.client("emr-serverless")
    s3 = ctx.client("s3")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(f"vpc-{_EC2_ID}", vpc), f"CreateVpc returned id {vpc!r}"
    rows = _wait(
        lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", []),
        lambda r: any(x["Ipv6CidrBlockState"]["State"] == "associated" for x in r),
        "IPv6 block association on the VPC",
    )
    block = next(x["Ipv6CidrBlock"] for x in rows if x["Ipv6CidrBlockState"]["State"] == "associated")
    assert block.endswith("00::/56"), f"the VPC was given IPv6 block {block!r}, not a /56"
    stem = block[: -len("00::/56")]
    first = _subnet(ctx, ec2, vpc, "10.63.1.0/24", stem + "01::/64")
    second = _subnet(ctx, ec2, vpc, "10.63.2.0/24", stem + "02::/64")
    v4_only = _subnet(ctx, ec2, vpc, "10.63.3.0/24", None)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-upd-sg-"), VpcId=vpc,
        Description="sim2real Hive application update",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(f"sg-{_EC2_ID}", sg), f"CreateSecurityGroup returned id {sg!r}"

    bucket = ctx.unique_name("sim2real-xsvc-upd-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    paths = {"hive.exec.scratchdir": f"s3://{bucket}/tmp",
             "hive.metastore.warehouse.dir": f"s3://{bucket}/tables"}
    runtime = [{"classification": "hive-site", "properties": {**paths, _OPT_IN: "true"}}]
    unopted = [{"classification": "hive-site", "properties": dict(paths)}]

    def launch(prefix: str, config) -> str:
        made = emrs.create_application(
            name=ctx.unique_name(prefix), releaseLabel=_RELEASE, type="HIVE",
            clientToken=ctx.unique_name("sim2real-tok-"), runtimeConfiguration=config,
            networkConfiguration={"subnetIds": [first], "securityGroupIds": [sg]},
            autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 30},
            tags={"sim2real": CHECK},
        )["applicationId"]
        ctx.on_cleanup(_teardown(lambda: _delete_app(emrs, made), "ResourceNotFoundException"))
        assert re.fullmatch(r"[0-9a-z]{1,64}", made), f"CreateApplication returned id {made!r}"
        got = _wait(lambda: emrs.get_application(applicationId=made)["application"],
                    lambda a: a["state"] != "CREATING", "an application leaving CREATING")
        assert got["state"] == "CREATED", f"an application settled in {got['state']!r}"
        return made

    app_id = launch("sim2real-xsvc-upd-app-", runtime)
    plain_id = launch("sim2real-xsvc-upd-v4-", unopted)
    read = lambda: emrs.get_application(applicationId=app_id)["application"]

    emrs.update_application(applicationId=app_id, clientToken=ctx.unique_name("sim2real-tok-"),
                            autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 12})
    app = read()
    assert app["autoStopConfiguration"] == {"enabled": True, "idleTimeoutMinutes": 12}, (
        f"the auto-stop update reads back as {app['autoStopConfiguration']!r}"
    )
    assert app["networkConfiguration"] == {"subnetIds": [first], "securityGroupIds": [sg]}, (
        f"an auto-stop-only update changed the network to {app['networkConfiguration']!r}"
    )
    assert app["runtimeConfiguration"] == runtime, (
        f"an auto-stop-only update changed the runtime configuration to {app['runtimeConfiguration']!r}"
    )

    emrs.update_application(applicationId=app_id, clientToken=ctx.unique_name("sim2real-tok-"),
                            networkConfiguration={"subnetIds": [second], "securityGroupIds": [sg]})
    app = read()
    assert app["networkConfiguration"] == {"subnetIds": [second], "securityGroupIds": [sg]}, (
        f"the subnet-only update reads back as {app['networkConfiguration']!r}"
    )
    assert app["runtimeConfiguration"] == runtime, (
        f"a subnet-only update changed the runtime configuration to {app['runtimeConfiguration']!r}"
    )
    assert app["autoStopConfiguration"] == {"enabled": True, "idleTimeoutMinutes": 12}, (
        f"a subnet-only update changed auto-stop to {app['autoStopConfiguration']!r}"
    )

    got = _refused(lambda: emrs.update_application(
        applicationId=app_id, clientToken=ctx.unique_name("sim2real-tok-"),
        networkConfiguration={"subnetIds": [v4_only], "securityGroupIds": [sg]}))
    assert got == ("ValidationException", (
        "IPv6 networking is enabled but one or more specified subnets do not support IPv6. "
        "All subnets must support IPv6 when IPv6 networking is configured."
    )), f"moving the kept opt-in onto an IPv4-only subnet was answered {got!r}"
    app = read()
    assert app["networkConfiguration"] == {"subnetIds": [second], "securityGroupIds": [sg]}, (
        f"the refused update left the network as {app['networkConfiguration']!r}"
    )

    emrs.update_application(applicationId=plain_id, clientToken=ctx.unique_name("sim2real-tok-"),
                            networkConfiguration={"subnetIds": [v4_only], "securityGroupIds": [sg]})
    plain = emrs.get_application(applicationId=plain_id)["application"]
    assert plain["networkConfiguration"] == {"subnetIds": [v4_only], "securityGroupIds": [sg]}, (
        f"without the opt-in the move to the IPv4-only subnet reads back as "
        f"{plain['networkConfiguration']!r}"
    )
    assert (plain["state"], plain["runtimeConfiguration"]) == ("CREATED", unopted), (
        f"the application without the opt-in reads {plain['state']!r} with "
        f"{plain['runtimeConfiguration']!r}"
    )
    assert (app["state"], app["runtimeConfiguration"]) == ("CREATED", runtime), (
        f"after the refusal the application reads {app['state']!r} with {app['runtimeConfiguration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
