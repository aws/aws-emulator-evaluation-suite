"""asgssh-launch-template-without-key-name-omits-it-from-version-data."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgssh-launch-template-without-key-name-omits-it-from-version-data"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch template declared with no KeyName reads back with no KeyName key at all.

    Wire grades only the create summary; a later describe's version DATA must keep every
    declared field's nesting, and an omitted field, KeyName above all, must stay absent.
    """
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.80.0.0/16")
    subnet = _subnet(ctx, ec2, vpc, "10.80.1.0/24", _usable_az(ec2))
    sg = _sg(ctx, ec2, vpc, ssh_from="10.80.0.0/16")
    profile = ctx.unique_name("sim2real-asgssh-profile-")
    declared = {
        "InstanceType": "t3.micro",
        "IamInstanceProfile": {"Name": profile},
        "MetadataOptions": {"HttpTokens": "required", "HttpPutResponseHopLimit": 2,
                            "HttpEndpoint": "enabled"},
        "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                               "DeleteOnTermination": True}],
        "TagSpecifications": [{"ResourceType": "instance",
                               "Tags": [{"Key": "InstanceGroupName", "Value": "quartzgroup1"}]}],
    }
    name = ctx.unique_name("sim2real-asgssh-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=declared,
                                    TagSpecifications=_tagspec("launch-template", name))
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                     f"launch template {lt_id}"))
    assert (lt["LaunchTemplate"]["DefaultVersionNumber"],
            lt["LaunchTemplate"]["LatestVersionNumber"]) == (1, 1), (
        f"a new template is at version 1/1; got {lt['LaunchTemplate']!r}")

    versions = ec2.describe_launch_template_versions(
        LaunchTemplateId=lt_id, Versions=["$Latest"])["LaunchTemplateVersions"]
    assert [v["VersionNumber"] for v in versions] == [1], (
        f"$Latest should resolve to exactly version 1; got {[v['VersionNumber'] for v in versions]!r}")
    data = versions[0]["LaunchTemplateData"]
    assert sorted(data) == sorted(declared), (
        f"the version data should hold exactly the declared keys {sorted(declared)!r}; got "
        f"{sorted(data)!r}")
    assert "KeyName" not in data, f"no KeyName was declared, yet the data reads {data.get('KeyName')!r}"
    for key, want in declared.items():
        assert data[key] == want, f"{key} should round-trip as {want!r}; got {data[key]!r}"


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asgssh"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 180.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, then raise.

    A NotFound counts as done. Anything else, or a dependency that never drains, raises so
    on_cleanup's caller records the failed delete instead of passing a leak as clean.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "DeleteConflict", "ResourceInUse", "ScalingActivityInProgress")
            if not retryable or time.monotonic() > deadline:
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
        time.sleep(5.0)


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-asgssh-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """An available AZ that offers the instance type — never a literal, never left to chance."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-asgssh-subnet-")
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _sg(ctx, ec2, vpc: str, ssh_from: str | None = None) -> str:
    """A security group with no ingress, or with tcp/22 from `ssh_from` only (never 0.0.0.0/0)."""
    name = ctx.unique_name("sim2real-asgssh-sg-")
    sg = ec2.create_security_group(VpcId=vpc, GroupName=name, Description="sim2real asgssh",
                                   TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                     f"security group {sg}"))
    if ssh_from:
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": ssh_from}]}])
    return sg

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
