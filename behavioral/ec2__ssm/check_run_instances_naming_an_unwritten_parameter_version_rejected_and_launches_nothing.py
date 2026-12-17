"""run-instances-naming-an-unwritten-parameter-version-rejected-and-launches-nothing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-naming-an-unwritten-parameter-version-rejected-and-launches-nothing"
GROUP = "ssm-alias-resolution"
SERVICES = ["ec2", "ssm"]

_BASE = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.1-x86_64"
_NEXT = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-6.12-x86_64"
_SIZE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what it returned."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _spec(*kinds: str) -> list[dict]:
    return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}]} for k in kinds]


def _at_version(ssm, name: str, version: int) -> str:
    """Poll until ``version`` is the parameter's served version; return its value."""
    deadline = time.monotonic() + 180
    answer = None
    while True:
        try:
            answer = ssm.get_parameter(Name=name)["Parameter"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        if answer is not None and answer["Version"] == version:
            return answer["Value"]
        if time.monotonic() > deadline:
            raise AssertionError(f"version {version} not served after 180 s; saw {answer!r}")
        time.sleep(1)


def _in_subnet(ec2, subnet: str) -> dict:
    """Instance id to (state, image) for every instance DescribeInstances lists in the subnet."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])
    return {i["InstanceId"]: (i["State"]["Name"], i["ImageId"])
            for p in pages for r in p["Reservations"] for i in r["Instances"]}


def _listed(ec2, subnet: str, iid: str) -> dict:
    """The subnet's instances, polled until the new launch ``iid`` is among them."""
    deadline = time.monotonic() + 120
    while True:
        present = _in_subnet(ec2, subnet)
        if iid in present:
            return present
        if time.monotonic() > deadline:
            raise AssertionError(f"the launch never listed in its subnet; saw {sorted(present)!r}")
        time.sleep(2)


def _end_instance(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    deadline = time.monotonic() + 600
    while True:
        try:
            got = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
            state = got["State"]["Name"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            state = "not yet visible"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance is {state!r} 600 s after termination")
        time.sleep(2)


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_SIZE}: {sorted(offered)!r}"
    return zones[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances naming a parameter version not yet written is refused SsmInvalidParameter and
    starts no instance; once the version exists the identical launch runs that version's image.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-systems-manager-parameter-to-find-AMI.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    base = ssm.get_parameter(Name=_BASE)["Parameter"]["Value"]
    upgrade = ssm.get_parameter(Name=_NEXT)["Parameter"]["Value"]
    assert base != upgrade, f"the two public parameters name one image {base!r}"

    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16", TagSpecifications=_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.63.4.0/24", AvailabilityZone=_zone(ec2),
                               TagSpecifications=_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    name = "/" + ctx.unique_name("sim2real-xsvc-pinned-ami-")
    ssm.put_parameter(Name=name, Value=base, Type="String", DataType="aws:ec2:image",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    served = _at_version(ssm, name, 1)
    assert served == base, f"version 1 serves {served!r}, expected {base!r}"

    def launch(reference: str, dry: bool):
        return ec2.run_instances(ImageId=reference, InstanceType=_SIZE, MinCount=1, MaxCount=1,
                                 SubnetId=subnet, DryRun=dry,
                                 TagSpecifications=_spec("instance", "volume"))

    control = _refused(lambda: launch(f"resolve:ssm:{name}:1", True))
    assert control == ("DryRunOperation",
                       "Request would have succeeded, but DryRun flag is set."), (
        f"a dry run naming the written version 1 answered {control!r}"
    )

    launched: list[str] = []
    ctx.on_cleanup(lambda: [_end_instance(ec2, i) for i in list(launched)])

    def launch_v2():
        out = launch(f"resolve:ssm:{name}:2", False)
        launched.extend(i["InstanceId"] for i in out["Instances"])
        return out

    got = _refused(launch_v2)
    assert got == ("SsmInvalidParameter", f"The following aliases are invalid: {name}:2"), (
        f"launching from unwritten parameter version 2 answered {got!r}"
    )
    present = _in_subnet(ec2, subnet)
    assert present == {}, f"the refused launch left instances in the subnet: {present!r}"

    ssm.put_parameter(Name=name, Value=upgrade, Type="String", DataType="aws:ec2:image",
                      Overwrite=True)
    served = _at_version(ssm, name, 2)
    assert served == upgrade, f"version 2 serves {served!r}, expected {upgrade!r}"

    started = launch_v2()["Instances"][0]
    iid = started["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{17}", iid), f"instance id is {iid!r}"
    present = _listed(ec2, subnet, iid)
    assert set(present) == {iid}, f"the subnet lists instances {sorted(present)!r}, expected one"
    assert present[iid][1] == upgrade, (
        f"the restored launch runs image {present[iid][1]!r}, expected version 2's {upgrade!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
