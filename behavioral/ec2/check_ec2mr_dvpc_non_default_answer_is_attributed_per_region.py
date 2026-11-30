"""ec2mr-dvpc-non-default-answer-is-attributed-per-region."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ec2mr-dvpc-non-default-answer-is-attributed-per-region"
GROUP = "default-vpc-membership"
SERVICES = ["ec2"]

# region-pinned: the scenario's three Regions. The claim is a relationship ACROSS them (per-region
# attribution), not a feature of any one, so the Region set itself is pinned rather than arbitrary.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")

#: A launch, its appearance in the answer, and its termination wait. Above 300, so the suite's
#: re-validation ceiling lifts to 1800 s. There is no other mechanism: an env-var gate is deleted.
_ANSWER_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c1", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The non-default-VPC answer is computed per region: an instance appears in exactly one region's.

    Launches an instance into a non-default VPC in one of three scenario regions, and asserts it
    enters exactly that region's answer and no other's, and leaves on termination.
    """
    require_tools("aws")
    name = ctx.unique_name("sim2real-ec2mr-")
    home = ctx.region
    assert home in _REGIONS, (
        f"this check asserts per-region attribution across {list(_REGIONS)!r} and is running in "
        f"{home!r}, which is not one of the scenario's regions"
    )

    ec2 = ctx.client("ec2", region=home)
    vpc = ec2.create_vpc(CidrBlock="10.185.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, home, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")
    az = _usable_az(ec2)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.185.1.0/24", AvailabilityZone=az,
                              TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, home, subnet))

    inst = ec2.run_instances(
        ImageId=_al2023_ami(ctx, home), InstanceType="t3.micro", MinCount=1, MaxCount=1,
        SubnetId=subnet, TagSpecifications=_tags("instance", name))["Instances"][0]
    inst_id = inst["InstanceId"]
    ctx.on_cleanup(lambda: _drop_instance(ctx, home, subnet, inst_id))
    assert inst["VpcId"] == vpc, (
        f"the launched instance {inst_id!r} reports VpcId={inst['VpcId']!r}, expected {vpc!r}"
    )

    # --- it enters the HOME region's answer ---------------------------------------------------- #
    got = _poll_until(lambda: _non_default_instances(ec2), lambda s: inst_id in s,
                      timeout_s=float(_ANSWER_DEADLINE_S), interval_s=5.0,
                      description=f"{inst_id} in {home}'s non-default answer")
    assert inst_id in got, (
        f"instance {inst_id!r} in the non-default VPC {vpc!r} never entered {home!r}'s answer "
        f"{sorted(got)!r}"
    )

    # --- and it is in no OTHER region's answer ------------------------------------------------ #
    for region in _REGIONS:
        if region == home:
            continue
        now = _non_default_instances(ctx.client("ec2", region=region))
        assert inst_id not in now, (
            f"instance {inst_id!r} was launched in {home!r} but appears in {region!r}'s non-default "
            f"answer {sorted(now)!r} — the regional endpoints share one namespace, so the per-region "
            f"attribution the task's answer requires has collapsed"
        )

    # --- the same answer through the CLI
    default_vpc = _default_vpc(ec2)
    raw = subprocess.run(
        ["aws", "ec2", "describe-instances", "--region", home,
         "--filters", "Name=instance-state-name,Values=pending,running,stopping,stopped",
         "--query", f"Reservations[].Instances[?VpcId!='{default_vpc}'].InstanceId",
         "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert raw.returncode == 0, f"aws describe-instances failed: {raw.stderr[-400:]}"
    cli = {i for group in json.loads(raw.stdout) for i in group}
    assert inst_id in cli, (
        f"the CLI derivation for {home!r} returned {sorted(cli)!r}, which lacks {inst_id!r}; the SDK "
        f"derivation returned {sorted(got)!r}"
    )

    # --- terminating it removes it again, so the answer tracks live state ---------------------- #
    ec2.terminate_instances(InstanceIds=[inst_id])
    final = _poll_until(lambda: _non_default_instances(ec2), lambda s: inst_id not in s,
                        timeout_s=float(_ANSWER_DEADLINE_S), interval_s=5.0,
                        description=f"{inst_id} out of {home}'s answer")
    assert inst_id not in final, (
        f"after terminating {inst_id!r}, {home!r}'s answer still lists it: {sorted(final)!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _al2023_ami(ctx, region: str) -> str:
    ami = ctx.client("ssm", region=region).get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM AMI alias resolved to {ami!r}, expected an ami-* id"
    return ami


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _non_default_instances(ec2) -> set[str]:
    """The answer for ONE region: instances whose VpcId is not the default's.

    The default VPC is resolved per call, from this client's own region, which is the point: a
    derivation that hoists it out of the loop is the bug this check is about.
    """
    default_id = _default_vpc(ec2)
    assert ec2.can_paginate("describe_instances"), "describe_instances reports no paginator"
    return {i["InstanceId"] for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name",
                  "Values": ["pending", "running", "stopping", "stopped"]}])
        for res in page["Reservations"] for i in res["Instances"]
        if i.get("VpcId") != default_id}


def _default_vpc(ec2) -> str:
    """The region's default VPC id, or "" where it holds none, so every instance is non-default.

    EC2 holds at most one default VPC per region; the answer is graded by this check's own
    instance, so it holds whatever default network the account has.
    """
    defaults = [v["VpcId"] for v in ec2.describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]]
    assert len(defaults) <= 1, (
        f"region {ec2.meta.region_name!r} lists {defaults!r} under isDefault=true; a region holds "
        f"at most one default VPC"
    )
    return defaults[0] if defaults else ""


def _state(ec2, inst: str) -> str:
    """The instance's state, or "not-yet-visible" while the id is still propagating.

    RunInstances returns an id that DescribeInstances does not resolve yet: measured against real AWS,
    `InvalidInstanceID.NotFound` one call after a successful launch. Letting that propagate would abort
    the poll below with an ERROR that reads exactly like a fidelity gap, so it is folded into a state
    the predicate simply has not reached. A genuinely absent instance therefore never satisfies the
    poll and the check still fails loudly, on the deadline, naming this value.
    """
    from botocore.exceptions import ClientError

    try:
        r = ec2.describe_instances(InstanceIds=[inst])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-visible"
        raise
    assert r and r[0]["Instances"], f"describe_instances({inst!r}) returned no instance"
    return r[0]["Instances"][0]["State"]["Name"]


def _drop_instance(ctx, region: str, subnet: str, inst: str) -> None:
    """Terminate and wait for BOTH the instance state and the subnet's ENI list.

    The two eventually-consistent views do not converge together: measured against real AWS, ENI
    release lags the instance reaching `terminated` by minutes, and the subnet delete right after
    this would otherwise race a `DependencyViolation`.
    """
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2", region=region)
    try:
        ec2.terminate_instances(InstanceIds=[inst])
        _poll_until(lambda: (_state(ec2, inst), _enis_in(ec2, subnet)),
                    lambda pair: pair[0] == "terminated" and pair[1] == [],
                    timeout_s=600.0, interval_s=10.0,
                    description=f"instance {inst} terminated and subnet {subnet} ENI-free")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise


def _enis_in(ec2, subnet: str) -> list[str]:
    """Network interface ids still in one subnet, paginated. The subnet-delete blocker."""
    assert ec2.can_paginate("describe_network_interfaces"), (
        "describe_network_interfaces reports no paginator"
    )
    return sorted(n["NetworkInterfaceId"] for page in
                  ec2.get_paginator("describe_network_interfaces").paginate(
                      Filters=[{"Name": "subnet-id", "Values": [subnet]}])
                  for n in page["NetworkInterfaces"])


def _drop_subnet(ctx, region: str, subnet: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2", region=region).delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _drop_vpc(ctx, region: str, vpc: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ec2", region=region).delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
