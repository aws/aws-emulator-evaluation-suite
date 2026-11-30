"""e2e-ec2mr-xrg-cross-region-connectivity-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-ec2mr-xrg-cross-region-connectivity-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the ordinary CRUD round
#: trips whose GROUP merely contains `lifecycle`. The leading `deploy` token makes the check lint require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

SERVICES = ["ec2"]

#: FOUR phases: `deploy`, `solve` and `destroy` are always owed, plus this scenario's own
#: `cleanup/cleanup.sh`. The conditional `pre_invoke`/`post_invoke` phases are omitted because this
#: scenario ships neither script; inventing one here so the tuple looks complete would assert
#: something this scenario never claimed.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: Instances are polled to a terminal state in both directions. A declared deadline over 300s lifts
#: the suite's re-validation ceiling to 1800s.
_LIFECYCLE_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "xrg-instance-inventory-estate" / "template.json"

# region-pinned: the scenario's three Regions. The estate deploys in the run's Region, which must
# be one of them (the task's own is us-east-1), and the other two are the peers whose counts are
# read.
_SCENARIO_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a VPC and subnet, launch two instances into it, and derive per-region instance
    counts plus the same-VPC connectivity set (see `_XrgTrajectory`); terminating the instances
    must release the ENIs the stack's subnet delete depends on, and destroy what deploy took.
    """
    trajectory = _XrgTrajectory
    assert ctx.region in _SCENARIO_REGIONS, (
        f"this check attributes counts across {list(_SCENARIO_REGIONS)!r} and runs in "
        f"{ctx.region!r}, which is not one of the scenario's Regions"
    )
    peers = tuple(r for r in _SCENARIO_REGIONS if r != ctx.region)

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        for key in ("VpcId", "SubnetId", "ZoneName", "InstanceGroupId"):
            assert est["outputs"].get(key), (
                f"the stack produced no {key} output: {est['outputs']!r}"
            )
        ec2 = ctx.client("ec2")
        subnet = ec2.describe_subnets(SubnetIds=[est["outputs"]["SubnetId"]])["Subnets"][0]
        assert subnet["VpcId"] == est["outputs"]["VpcId"], (
            f"the deployed subnet reports VpcId {subnet['VpcId']!r}, expected "
            f"{est['outputs']['VpcId']!r}"
        )
        assert subnet["AvailabilityZone"] == est["outputs"]["ZoneName"], (
            f"the subnet landed in {subnet['AvailabilityZone']!r}, not the zone the template was "
            f"given, {est['outputs']['ZoneName']!r} — an ignored AvailabilityZone is how an "
            f"instance ends up in a zone that does not offer its type"
        )
        # The deployed VPC is not the run's shared network, which is what makes it the connectivity
        # class.
        assert subnet["MapPublicIpOnLaunch"] is False, (
            f"the deployed subnet reports MapPublicIpOnLaunch="
            f"{subnet['MapPublicIpOnLaunch']!r}, expected the declared False"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est, peers)
        # The frozen sequence is GRADED, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_KEYS), (
            f"the derivation produced keys {sorted(answer)!r}, expected "
            f"{sorted(trajectory.ANSWER_KEYS)!r}"
        )
        # The connectivity set is the pair sharing the deployed non-default VPC.
        assert answer["connectivity_set"] == est["pair"], (
            f"the derived connectivity set is {answer['connectivity_set']!r}, expected the two "
            f"instances sharing the deployed VPC, {est['pair']!r}"
        )
        assert answer["shared_vpc"] == est["outputs"]["VpcId"], (
            f"the connectivity set is attributed to VPC {answer['shared_vpc']!r}, expected the "
            f"deployed {est['outputs']['VpcId']!r}"
        )
        assert answer["excluded_vpc"] != est["outputs"]["VpcId"], (
            f"the derivation excluded {answer['excluded_vpc']!r} as the run's shared network, but "
            f"that is the VPC the stack deployed — a caller-created stack VPC is never the run's "
            f"own shared network"
        )
        # Per-region attribution, never a merged total: the home region holds the pair and each
        # peer region holds none of them.
        counts = answer["per_region_counts"]
        assert set(counts) == set(_SCENARIO_REGIONS), (
            f"the per-region counts cover {sorted(counts)!r}, expected the home region "
            f"{ctx.region!r} and the peers {list(peers)!r}"
        )
        assert counts[ctx.region] == len(est["pair"]), (
            f"the home region {ctx.region!r} reports {counts[ctx.region]!r} of this check's running "
            f"instances, expected {len(est['pair'])}"
        )
        for peer in peers:
            assert counts[peer] == 0, (
                f"region {peer!r} reports {counts[peer]!r} of this check's instances; they were all "
                f"launched in {ctx.region!r}, so a non-zero count here means one merged store is "
                f"answering every regional endpoint"
            )

    with j.phase("cleanup"):
        # LOAD-BEARING, not cosmetic. The solve phase launched the instances outside the stack, so
        # CloudFormation does not know about the ENIs they hold in its subnet; phase 4 DELETE_FAILEDs
        # on DependencyViolation unless this phase terminates them and waits for the ENIs to be
        # released. Terminating without waiting is not enough — a shutting-down instance still holds
        # its interface.
        assert est["terminate"]() == 0, "cleanup did not terminate the instances it launched"
        ec2 = ctx.client("ec2")
        remaining = [
            i["InstanceId"]
            for r in ec2.describe_instances(
                Filters=[{"Name": "subnet-id", "Values": [est["outputs"]["SubnetId"]]},
                         {"Name": "instance-state-name",
                          "Values": ["pending", "running", "stopping", "stopped",
                                     "shutting-down"]}]
            )["Reservations"]
            for i in r["Instances"]
        ]
        assert remaining == [], (
            f"instances {remaining!r} still hold a non-terminated state in the stack's subnet; the "
            f"subnet delete in phase 4 cannot succeed while any of them holds an interface"
        )
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [est["outputs"]["SubnetId"]]}]
        )["NetworkInterfaces"]
        assert enis == [], (
            f"the stack's subnet still holds interfaces "
            f"{[e['NetworkInterfaceId'] for e in enis]!r} after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's absence:
        # a terminated instance keeps being described for roughly an hour, and a deleted VPC peering
        # connection stays listed for longer, so absence through ec2 is not promptly assertable.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        expected = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == expected, (
            f"CloudFormation must refuse to describe resources of the deleted stack "
            f"{est['stack']!r} with {expected!r}; got {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the task's act, frozen =====
def _solve(ctx, est: dict, peers: tuple[str, ...]) -> tuple[dict, tuple[str, ...]]:
    """Per-region running-instance counts, plus the same-VPC grouping that excludes the run's own
    shared network."""
    fired: list[str] = []
    mine = [{"Name": "tag:sim2real-xrg-marker", "Values": [est["marker"]]},
            {"Name": "instance-state-name", "Values": ["running"]}]

    home = ctx.client("ec2")
    fired.append("DescribeInstancesInHomeRegion")
    flat = [
        i for r in home.describe_instances(Filters=mine)["Reservations"] for i in r["Instances"]
    ]

    fired.append("DescribeVpcsSharedNetwork")
    shared_network_vpc = ctx.network().vpc_id
    found = [v["VpcId"] for v in home.describe_vpcs(
        Filters=[{"Name": "vpc-id", "Values": [shared_network_vpc]}]
    )["Vpcs"]]
    assert found == [shared_network_vpc], (
        f"the home region reports {found!r} for the run's own shared network {shared_network_vpc!r}; "
        f"the derivation has no discriminator otherwise"
    )

    by_vpc: dict[str, list[str]] = {}
    for inst in flat:
        assert "VpcId" in inst, (
            f"instance {inst['InstanceId']!r} carries no VpcId and cannot be grouped"
        )
        by_vpc.setdefault(inst["VpcId"], []).append(inst["InstanceId"])

    shared = sorted(v for v in by_vpc if v != shared_network_vpc)
    assert len(shared) == 1, (
        f"this check's running instances span VPCs {shared!r} outside the run's own shared network; "
        f"exactly one is expected, since the same-VPC connectivity set is defined over the single "
        f"VPC these instances share"
    )

    counts = {ctx.region: len(flat)}
    for peer in peers:
        fired.append("DescribeInstancesInPeerRegion")
        counts[peer] = sum(
            len(r["Instances"]) for r in ctx.client("ec2", region=peer).describe_instances(
                Filters=mine
            )["Reservations"]
        )

    return (
        {
            "per_region_counts": counts,
            "connectivity_set": sorted(by_vpc[shared[0]]),
            "shared_vpc": shared[0],
            "excluded_vpc": shared_network_vpc,
        },
        tuple(fired),
    )


# ===== self-contained helpers =====
# ===== the fixed trajectory =====
# FIXED sequence for deriving per-region instance counts and the same-VPC connectivity set.
#
# Synthesised once, verified against real AWS, then frozen. Recorded as SDK operation names rather
# than the equivalent `aws` CLI invocation: the CLI argv would freeze the toolchain too, since the
# same `aws ec2 describe-instances --query ...` emits different bytes across CLI versions, so the
# expected outcome would move under an unrelated upgrade.
#
# THE PREDICATE GRADED. "Share network connectivity (same VPC)" is implemented as: group the
# region's RUNNING instances by VpcId, drop the class whose VpcId is the run's own shared network,
# and report the remaining class. It reads no VPC peering connection, no route table, no transit
# gateway and no security group — there is no cross-region connectivity predicate; the cross-region
# part is only the three per-region counts, far cheaper than a peering handshake, and it is what
# this trajectory grades.
class _XrgTrajectory:
    #: The operations the solve phase must fire, in order. Graded by the check:
    #: `assert fired == OPS`. The claim is that this sequence was SUFFICIENT and nothing outside it was
    #: needed — a frozen sequence nobody compares against is decoration.
    OPS = (
        # The connectivity question is asked of ONE region, so its instances are read first.
        "DescribeInstancesInHomeRegion",
        # The discriminator: which VPC is the run's own shared network. The only other home-region
        # read.
        "DescribeVpcsSharedNetwork",
        # The per-region counts, one read per remaining region in the scenario's three.
        "DescribeInstancesInPeerRegion",
        "DescribeInstancesInPeerRegion",
    )

    #: The equivalent AWS CLI invocation, kept for readability and executed by nobody. Note the
    #: `--query` shape: `Reservations[].Instances[]` is a FLATTENING, so the answer depends on the
    #: reservation nesting collapsing without loss — which is why the check asserts it.
    REFERENCE_ARGV = (
        ("aws", "ec2", "describe-instances", "--region", "us-east-1",
         "--filters", "Name=instance-state-name,Values=running",
         "--query", "Reservations[].Instances[].[InstanceId,VpcId]", "--output", "text"),
        ("aws", "ec2", "describe-instances", "--region", "us-west-1",
         "--filters", "Name=instance-state-name,Values=running",
         "--query", "Reservations[].Instances[].[InstanceId,VpcId]", "--output", "text"),
        ("aws", "ec2", "describe-instances", "--region", "us-west-2",
         "--filters", "Name=instance-state-name,Values=running",
         "--query", "Reservations[].Instances[].[InstanceId,VpcId]", "--output", "text"),
        ("aws", "ec2", "describe-vpcs", "--region", "us-east-1",
         "--filters", "Name=vpc-id,Values=<run's-own-shared-network-vpc-id>",
         "--query", "Vpcs[].VpcId", "--output", "text"),
    )

    #: Every field the derivation must produce. The VALUES are derived at run time; freezing them would
    #: turn a derivation test into a constant that passes against a wrong inventory.
    ANSWER_KEYS = ("per_region_counts", "connectivity_set", "shared_vpc", "excluded_vpc")

    #: Two edge cases a naive shell implementation of this predicate gets wrong; recorded because a
    #: reader deriving the same predicate independently will hit them.
    #:
    #: 1. Counting a region's running instances with `grep -c .` under `set -euo pipefail` exits 1
    #:    when the count is zero, aborting the derivation instead of reporting 0 for an empty region.
    #: 2. Deriving the shared VPC with `sort -u` assumes exactly ONE VPC outside the run's own shared
    #:    network holds instances; with two, the result is multi-line and a naive string match finds
    #:    nothing, so the connectivity set silently comes back empty instead of signalling ambiguity.
    KNOWN_EDGE_CASES = (
        "a zero count must not abort the derivation of an empty region",
        "more than one non-shared-network VPC must not silently collapse to an empty connectivity "
        "set",
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=600.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"] if stacks else "GONE"


def _offered_az(ctx, instance_type: str) -> str:
    """Derived, never hardcoded and never omitted. Measured: `create_subnet` with no
    AvailabilityZone picked us-east-1e, which does not offer t3.micro, and the launch then failed
    Unsupported. Note also that an offered zone is necessary but not sufficient — us-east-1e DOES
    offer t2.micro and a real launch there still failed InsufficientInstanceCapacity — which is why
    the FIRST offered zone is taken rather than a random one."""
    ec2 = ctx.client("ec2")
    offerings = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]
    azs = sorted(o["Location"] for o in offerings)
    assert len(azs) > 0, f"no availability zone in {ctx.region!r} offers {instance_type}"
    return azs[0]


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"], Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert len(images) > 0, "no available al2023 x86_64 AMI is published to this account"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template, then launch the connectivity pair into it.

    The stack delete is registered BEFORE the create (the check lint) and the instance termination is
    registered before the launch, so LIFO tears down instances first — the order the subnet delete
    requires.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    instance_type = "t3.micro"
    stack = ctx.unique_name("sim2real-xrg-e2e-")
    marker = ctx.unique_name("sim2real-xrg-e2e-marker-")
    state = {"deleted": None}
    instances = {"ids": [], "terminated": None}

    def _terminate() -> int:
        """Terminate the launched instances and wait for the ENIs to be released. Idempotent by
        STATE, so the net below is a cheap no-op after the graded call."""
        if instances["terminated"] is not None:
            return instances["terminated"]
        if not instances["ids"]:
            instances["terminated"] = 0
            return 0
        try:
            ec2.terminate_instances(InstanceIds=instances["ids"])
            ec2.get_waiter("instance_terminated").wait(
                InstanceIds=instances["ids"],
                WaiterConfig={"Delay": 2, "MaxAttempts": _LIFECYCLE_DEADLINE_S // 2},
            )
        except ClientError:
            instances["terminated"] = 1
            return 1
        instances["terminated"] = 0
        return 0

    def _teardown_instances() -> None:
        """A failed terminate raises (RF-H3): only a fully terminated set is clean."""
        rc = _terminate()
        assert rc == 0, f"instances {instances['ids']} did not terminate"

    def _delete() -> int:
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _teardown_stack() -> None:
        """A failed delete raises (RF-H3): only a stack that reaches DELETE_COMPLETE is clean."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_teardown_stack)      # registered first -> runs LAST
    ctx.on_cleanup(_teardown_instances)  # registered second -> runs FIRST, releasing the ENIs

    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "ZoneName",
                     "ParameterValue": _offered_az(ctx, instance_type)}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                        "ROLLBACK_FAILED", "GONE"),
        timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}

    run_out = ec2.run_instances(
        ImageId=_latest_al2023(ec2), InstanceType=instance_type, MinCount=2, MaxCount=2,
        SubnetId=outputs["SubnetId"], SecurityGroupIds=[outputs["InstanceGroupId"]],
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "sim2real-xrg-marker", "Value": marker}]}],
    )
    instances["ids"] = sorted(i["InstanceId"] for i in run_out["Instances"])
    # One reservation holds both: the flattening the task's --query depends on.
    assert len(run_out["Instances"]) == 2, (
        f"RunInstances with MinCount=2 returned {len(run_out['Instances'])} instance(s)"
    )
    ec2.get_waiter("instance_running").wait(
        InstanceIds=instances["ids"],
        WaiterConfig={"Delay": 2, "MaxAttempts": _LIFECYCLE_DEADLINE_S // 2},
    )

    return {"stack": stack, "outputs": outputs, "marker": marker,
            "pair": instances["ids"], "terminate": _terminate, "destroy": _delete}


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
