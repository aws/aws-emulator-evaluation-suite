"""asglf-kms-key-without-encrypted-flag-rejected-at-launch."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-kms-key-without-encrypted-flag-rejected-at-launch"
GROUP = "negative-boundary"
SERVICES = ["ec2", "kms"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template's block device may name a KmsKeyId with Encrypted=false or omitted, but
    RunInstances from it is refused synchronously with InvalidParameterDependency and mints no
    instance; the same key with Encrypted=true passes the identical DryRun."""
    ec2 = ctx.client("ec2")
    subnet = _network(ctx, "10.93.0.0/16")
    key = _key(ctx, "dep")

    for label, enc in (("Encrypted=false", False), ("Encrypted omitted", None)):
        lt = _launch_template(ctx, _template_data(ctx, key["Arn"], encrypted=enc))
        ebs = ec2.describe_launch_template_versions(
            LaunchTemplateId=lt["LaunchTemplateId"], Versions=["1"])["LaunchTemplateVersions"][0][
            "LaunchTemplateData"]["BlockDeviceMappings"][0]["Ebs"]
        stored = (ebs.get("Encrypted"), ebs.get("KmsKeyId"))
        assert stored == (enc, key["Arn"]), f"{label}: the template stored {stored!r}"
        for dry in (True, False):
            got = _error(lambda lt=lt, dry=dry: ec2.run_instances(
                MinCount=1, MaxCount=1, SubnetId=subnet, DryRun=dry,
                LaunchTemplate={"LaunchTemplateId": lt["LaunchTemplateId"], "Version": "1"}))
            assert got == (_ERR_PARAM_DEPENDENCY, _MSG_PARAM_DEPENDENCY), (
                f"{label}, DryRun={dry}: RunInstances returned {got!r}")
        minted = [i["InstanceId"] for r in ec2.describe_instances(Filters=[
            {"Name": "subnet-id", "Values": [subnet]}])["Reservations"] for i in r["Instances"]]
        assert minted == [], f"{label}: a refused launch minted instances {minted!r}"

    lt_ok = _launch_template(ctx, _template_data(ctx, key["Arn"]))
    got = _error(lambda: ec2.run_instances(
        MinCount=1, MaxCount=1, SubnetId=subnet, DryRun=True,
        LaunchTemplate={"LaunchTemplateId": lt_ok["LaunchTemplateId"], "Version": "1"}))
    assert got == (_ERR_DRY_RUN, _MSG_DRY_RUN), (
        f"the Encrypted=true control's DryRun returned {got!r}")


_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ERR_PARAM_DEPENDENCY = "InvalidParameterDependency"
_ERR_DRY_RUN = "DryRunOperation"
_MSG_DRY_RUN = "Request would have succeeded, but DryRun flag is set."
_MSG_PARAM_DEPENDENCY = "The parameter KmsKeyId requires the parameter Encrypted to be set."


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises. RAISES if the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _network(ctx, cidr: str) -> str:
    """A VPC with one private subnet in an AZ offering t3.micro; returns the subnet id.

    No internet gateway and no NAT: the launches under test fail before the guest boots, and the
    positive controls only need EC2 to report the instance running, not to reach anything.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available AZ in {ctx.region!r} offers t3.micro: {sorted(offered)!r}"
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-asglf-")}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr.replace(".0.0/16", ".1.0/24"),
                            AvailabilityZone=zones[0])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _retry_dependency(fn, timeout_s: float = 300.0) -> None:
    """Retry a delete refused with DependencyViolation (an instance ENI still releasing)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(10)


def _key(ctx, label: str) -> dict:
    """A fresh symmetric customer key; its 7-day scheduled deletion is registered first."""
    kms = ctx.client("kms")
    meta = kms.create_key(Description=ctx.unique_name(f"sim2real-asglf-{label}-"),
                          Tags=[{"TagKey": "sim2real", "TagValue": "asglf"}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(
        KeyId=meta["KeyId"], PendingWindowInDays=7), "NotFoundException"))
    return meta


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template_data(ctx, key_ref, *, encrypted=True, instance_type="t3.micro") -> dict:
    """Launch template data: one encrypted 8 GiB gp3 root volume under a customer key, plus
    instance tags."""
    ami = ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]
    ebs = {"VolumeSize": 8, "VolumeType": "gp3", "DeleteOnTermination": True}
    if encrypted is not None:
        ebs["Encrypted"] = encrypted
    if key_ref is not None:
        ebs["KmsKeyId"] = key_ref
    return {"ImageId": ami, "InstanceType": instance_type,
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": ebs}],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": "asglf"}]}]}


def _launch_template(ctx, data: dict) -> dict:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-asglf-lt-")
    lt = ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)[
        "LaunchTemplate"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(
        LaunchTemplateId=lt["LaunchTemplateId"]), "InvalidLaunchTemplateId.NotFound"))
    return lt


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
