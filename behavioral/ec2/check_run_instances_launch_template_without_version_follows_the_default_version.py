"""run-instances-launch-template-without-version-follows-the-default-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-launch-template-without-version-follows-the-default-version"
GROUP = "launch-template"
SERVICES = ["ec2"]

_SMALL = "t3.nano"
_LARGER = "t3.micro"
_VERSION_TAG = "aws:ec2launchtemplate:version"
_THROTTLES = ("RequestLimitExceeded", "Throttling")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    return max(5.0, min(cap, left - 30.0))


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no available Amazon-owned AL2023 x86_64 image was listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for(ec2, net, kinds) -> str:
    """A subnet of the run network in a zone that offers every type in ``kinds``."""
    zones = None
    for kind in kinds:
        offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [kind]}])["InstanceTypeOfferings"]}
        zones = offered if zones is None else zones & offered
    usable = [z for z in net.availability_zones if z in zones]
    assert usable, f"no zone of the run network {net.availability_zones!r} offers {kinds!r}"
    return net.subnets[usable[0]]


def _instance(ec2, instance_id):
    """The instance record, or None while a fresh id is not yet listed."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0] if found else None


def _terminate(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(lambda: (_instance(ec2, instance_id) or {"State": {"Name": "terminated"}})["State"]["Name"],
           lambda s: s == "terminated", budget_s=budget_s,
           what=f"instance {instance_id} terminating")


def _template_data(ami: str, kind: str, variant: str) -> dict:
    labels = [{"Key": "sim2real", "Value": "lt-default-version"}, {"Key": "variant", "Value": variant}]
    return {
        "ImageId": ami,
        "InstanceType": kind,
        "TagSpecifications": [{"ResourceType": "instance", "Tags": labels},
                              {"ResourceType": "volume", "Tags": labels}],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RunInstances naming a launch template with no Version launches its default version, not the
    latest, and follows the default once ModifyLaunchTemplate moves it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_LaunchTemplateSpecification.html
    """
    ec2 = ctx.client("ec2")
    ami = _amazon_linux(ec2)
    subnet = _subnet_for(ec2, ctx.network(), (_SMALL, _LARGER))
    name = ctx.unique_name("sim2real-ltdef-")

    created = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData=_template_data(ami, _SMALL, "one"),
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": "lt-default-version"}]}],
    )["LaunchTemplate"]
    lt_id = created["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert lt_id.startswith("lt-"), f"CreateLaunchTemplate returned id {lt_id!r}"

    second = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData={
            "InstanceType": _LARGER,
            "TagSpecifications": _template_data(ami, _LARGER, "two")["TagSpecifications"],
        },
    )["LaunchTemplateVersion"]
    assert second["VersionNumber"] == 2, f"the second version is numbered {second['VersionNumber']!r}"

    pointers = ec2.describe_launch_templates(LaunchTemplateIds=[lt_id])["LaunchTemplates"][0]
    assert (pointers["DefaultVersionNumber"], pointers["LatestVersionNumber"]) == (1, 2), (
        f"after adding version 2 the template reads default/latest "
        f"{(pointers['DefaultVersionNumber'], pointers['LatestVersionNumber'])!r}, expected (1, 2)")

    def launch() -> str:
        for attempt in range(6):
            try:
                out = ec2.run_instances(MinCount=1, MaxCount=1, SubnetId=subnet,
                                        LaunchTemplate={"LaunchTemplateId": lt_id})
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in _THROTTLES or attempt == 5:
                    raise
                time.sleep(2 ** attempt)
        iid = out["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda i=iid: _terminate(ec2, i, _left(ctx, 600.0)))
        assert iid.startswith("i-"), f"RunInstances returned instance id {iid!r}"
        return iid

    def launched_as(iid: str) -> tuple:
        inst = _until(lambda: _instance(ec2, iid), lambda r: r is not None,
                      budget_s=_left(ctx, 120.0), what=f"instance {iid} becoming visible")
        labels = _until(
            lambda: {t["Key"]: t["Value"] for t in ec2.describe_tags(
                Filters=[{"Name": "resource-id", "Values": [iid]}])["Tags"]},
            lambda t: _VERSION_TAG in t and "variant" in t,
            budget_s=_left(ctx, 120.0), what=f"tags of {iid} listing the template version")
        return inst["InstanceType"], labels[_VERSION_TAG], labels["variant"]

    first = launched_as(launch())
    assert first == (_SMALL, "1", "one"), (
        f"a launch with no Version while default=1 and latest=2 came up as "
        f"(type, template version, variant) {first!r}, expected {(_SMALL, '1', 'one')!r}")

    moved = ec2.modify_launch_template(LaunchTemplateId=lt_id, DefaultVersion="2")["LaunchTemplate"]
    assert moved["DefaultVersionNumber"] == 2, (
        f"ModifyLaunchTemplate answered default version {moved['DefaultVersionNumber']!r}, expected 2")
    reread = ec2.describe_launch_templates(LaunchTemplateIds=[lt_id])["LaunchTemplates"][0]
    assert reread["DefaultVersionNumber"] == 2, (
        f"DescribeLaunchTemplates reads default version {reread['DefaultVersionNumber']!r} after the move")

    after = launched_as(launch())
    assert after == (_LARGER, "2", "two"), (
        f"a launch with no Version after the default moved to 2 came up as {after!r}, "
        f"expected {(_LARGER, '2', 'two')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
