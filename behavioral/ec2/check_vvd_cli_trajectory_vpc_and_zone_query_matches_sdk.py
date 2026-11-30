"""vvd-cli-trajectory-vpc-and-zone-query-matches-sdk."""

from __future__ import annotations

import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "vvd-cli-trajectory-vpc-and-zone-query-matches-sdk"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI's `create-vpc --output text` projection, its `wait vpc-available`, and its
    `describe-availability-zones` zone-name slice each match what the SDK sees for the same VPC
    and zones, since CLI-only automation depends on these projections agreeing with boto3.
    """
    require_tools("aws")
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-cli-")
    vpc = _cli(ctx, ["ec2", "create-vpc", "--cidr-block", "10.0.0.0/16", "--tag-specifications",
                     f"ResourceType=vpc,Tags=[{{Key=Name,Value={tag}}}]",
                     "--query", "Vpc.VpcId", "--output", "text"])
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    assert vpc.startswith("vpc-") and " " not in vpc and "\t" not in vpc, (
        f"the CLI's text projection of Vpc.VpcId is {vpc!r}, not one bare id"
    )
    _cli(ctx, ["ec2", "wait", "vpc-available", "--vpc-ids", vpc])
    sdk = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [tag]}])["Vpcs"]
    assert [(v["VpcId"], v["State"]) for v in sdk] == [(vpc, "available")], (
        f"after the CLI waiter returned, the SDK sees {sdk!r} under the Name tag"
    )

    text = _cli(ctx, ["ec2", "describe-availability-zones", "--filters",
                      "Name=state,Values=available", "--query",
                      "AvailabilityZones[0:2].ZoneName", "--output", "text"])
    cli_zones = text.split()
    assert cli_zones == _azs(ec2, 2), (
        f"the CLI's zone slice is {cli_zones!r}, the SDK's first two available zones are "
        f"{_azs(ec2, 2)!r}"
    )


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; a failed delete raises."""
    from botocore.exceptions import ClientError

    for _ in range(40):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if "DependencyViolation" not in code:
                raise RuntimeError(f"could not delete {what}: {code}") from exc
            time.sleep(5)
    raise RuntimeError(f"{what} still not deletable after retries")


def _cli(ctx, args: list[str]) -> str:
    """Run the aws CLI against the target and return stripped stdout.

    env=ctx.subprocess_env() is not optional: it supplies the target's credentials and strips
    the ambient profile, which belongs to another account.
    """
    proc = subprocess.run(["aws", *args], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, f"aws {' '.join(args)} exited {proc.returncode}: {proc.stderr[-400:]}"
    return proc.stdout.strip()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
