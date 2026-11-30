"""asglf-run-instances-under-disabled-key-blocked."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asglf-run-instances-under-disabled-key-blocked"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "kms"]

_REASON = "Client.InvalidKMSKey.InvalidState"


@tags("axis:negative-delivery", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances under a launch template whose encrypted root volume names a DISABLED key passes
    DryRun and mints an instance id, but the instance settles terminated with state reason
    Client.InvalidKMSKey.InvalidState; an enabled sibling key runs and encrypts the root volume."""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    subnet = _network(ctx, "10.91.0.0/16")
    bad = _key(ctx, "rid")
    good = _key(ctx, "rie")
    kms.disable_key(KeyId=bad["KeyId"])
    lt_bad = _launch_template(ctx, _template_data(ctx, bad["Arn"]))
    lt_good = _launch_template(ctx, _template_data(ctx, good["Arn"]))

    code = _error_code(lambda: ec2.run_instances(
        MinCount=1, MaxCount=1, SubnetId=subnet, DryRun=True,
        LaunchTemplate={"LaunchTemplateId": lt_bad["LaunchTemplateId"], "Version": "$Latest"}))
    assert code == "DryRunOperation", f"DryRun under a disabled key returned {code!r}"

    iid, settled = _run_and_settle(ctx, lt_bad["LaunchTemplateId"], subnet)
    assert settled == ("terminated", _REASON), (
        f"an instance under a disabled key settled {settled!r}, expected "
        f"('terminated', {_REASON!r})")

    ok_iid, ok_settled = _run_and_settle(ctx, lt_good["LaunchTemplateId"], subnet)
    assert ok_settled == ("running", None), f"the enabled-key control settled {ok_settled!r}"
    vols = ec2.describe_volumes(Filters=[{"Name": "attachment.instance-id",
                                          "Values": [ok_iid]}])["Volumes"]
    got = [(v["Encrypted"], v.get("KmsKeyId")) for v in vols]
    assert got == [(True, good["Arn"])], f"the control's volumes read {got!r}"


_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded poll to an observable condition. RAISES on the deadline, never returns a miss."""
    deadline = time.monotonic() + timeout_s
    last = probe()
    while not predicate(last):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)
        last = probe()
    return last


def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES if the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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
    """A cleanup running undo(); only the resource's own not-found codes mean it is already gone."""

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


def _instance_state(ec2, iid: str) -> tuple:
    """(state, state-reason code); a just-minted id EC2 does not list yet reads as "unlisted"."""
    try:
        i = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return ("unlisted", None)
        raise
    return (i["State"]["Name"], (i.get("StateReason") or {}).get("Code"))


def _run_and_settle(ctx, lt_id: str, subnet: str) -> tuple[str, tuple]:
    """RunInstances from the template; terminate-and-wait is registered before anything else is
    read. Returns (instance id, settled (state, reason)) where settled is running or terminated."""
    ec2 = ctx.client("ec2")
    iid = ec2.run_instances(MinCount=1, MaxCount=1, SubnetId=subnet, LaunchTemplate={
        "LaunchTemplateId": lt_id, "Version": "$Latest"})["Instances"][0]["InstanceId"]

    def _terminate() -> None:
        try:
            ec2.terminate_instances(InstanceIds=[iid])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return
            raise
        _poll(lambda: _instance_state(ec2, iid)[0], lambda s: s == "terminated",
              timeout_s=300, interval_s=10, description=f"{iid} terminated")

    ctx.on_cleanup(_terminate)
    settled = _poll(lambda: _instance_state(ec2, iid), lambda s: s[0] in ("running", "terminated"),
                    timeout_s=300, interval_s=4, description=f"instance {iid} settles")
    return iid, settled


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
