"""ec2mr-byvpc-e2e-multi-vpc-grouping-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-byvpc-e2e-multi-vpc-grouping-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the shipped checks whose
#: GROUP is plain `lifecycle`. The leading `deploy` token is what makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is exercised hard here, but as the INFRASTRUCTURE
#: of the replay — the deploy/destroy front end — not as what is under test.
SERVICES = ["ec2"]

#: Execution order as a module-level literal, entered through `with` blocks — deliberately
#: not a dispatch table, whose `PHASE_FNS[p](ctx)` is an ast.Subscript that gate_scenario._callee
#: cannot resolve, so S6's destroy-before-apply rule would silently stop firing.
#:
#: FOUR phases, and each omission is recorded rather than faked. `setup` is absent because the
#: estate here is two VPCs, one populated and one empty, and "empty" is a property of the deploy
#: rather than data seeded into it. The arguable case is the out-of-band interface in the empty VPC —
#: created by a separate CreateNetworkInterface call rather than by the template — but it is estate
#: construction, nothing resets it between trials, and calling it `setup` would invent a hook that
#: does not exist. `pre_invoke` and `post_invoke` are absent because this scenario family is
#: read-only introspection, so there is no mutation to reset before a trial or restore after one.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2mr_byvpc_grouping_estate" / "template.json"

#: A stack carrying two EC2 instances takes minutes to create and minutes to delete. Declaring the
#: poll deadline in the source is the whole mechanism: behavioral_validate._declared_deadline_s reads
#: it and lifts the suite's re-validation ceiling to 1800s. There is no env flag, and must not be.
_STACK_DEADLINE_S = 600.0


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation-built pair of VPCs must group into one populated and one EMPTY group, across
    the full deploy/solve/cleanup/destroy lifecycle: an interface the template does not own must be
    removed before the stack can be deleted, and destroy must release what deploy took.
    """
    trajectory = _Ec2mrByvpcTrajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    tok = ctx.unique_name("sim2real-ec2mr-byvpc-e2e-")
    ec2 = ctx.client("ec2")
    state: dict = {"eni": None}

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok)
        for key in ("vpc_a", "vpc_b", "subnet_b", "sg_b"):
            assert est[key], f"the stack produced no output for {key!r}: {est!r}"
        stack_instances = sorted([est["a1"], est["a2"]])
        assert len(set(stack_instances)) == 2, (
            f"the template declares two distinct instances; the outputs name {stack_instances!r}"
        )
        assert est["vpc_a"] != est["vpc_b"], (
            f"the two VPC outputs must differ; both read {est['vpc_a']!r}"
        )

        for iid in stack_instances:
            inst = _poll(lambda i=iid: _one(ec2, i),
                         lambda i: i["State"]["Name"] == "running",
                         timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                         description=f"instance {iid} reaches running")
            assert inst["VpcId"] == est["vpc_a"], (
                f"{iid} was declared in the populated VPC {est['vpc_a']!r}; DescribeInstances reports "
                f"{inst.get('VpcId')!r}"
            )

        # The out-of-band interface, in the EMPTY VPC: a resource the template does not own, which is
        # what makes the cleanup phase load-bearing. Registered net first, then created.
        eni = ec2.create_network_interface(
            SubnetId=est["subnet_b"], Groups=[est["sg_b"]],
            Description=f"{tok} out-of-band interface in the empty VPC",
            TagSpecifications=[{"ResourceType": "network-interface",
                                "Tags": [{"Key": "Name", "Value": tok}]}])["NetworkInterface"]
        state["eni"] = eni["NetworkInterfaceId"]
        ctx.on_cleanup(lambda: _release_eni_net(ec2, state))
        assert eni["VpcId"] == est["vpc_b"], (
            f"the out-of-band interface must live in the empty VPC {est['vpc_b']!r}; it reports "
            f"{eni.get('VpcId')!r}"
        )
        assert (eni.get("Attachment") or {}) == {}, (
            f"the out-of-band interface must be unattached, so it contributes no instance to any "
            f"group; it reports {eni.get('Attachment')!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est, trajectory)
        # The frozen sequence is GRADED, not decoration: the claim is that these calls were
        # sufficient and that nothing outside them was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The DERIVATION, computed from the bytes read at run time — never a frozen value.
        groups = answer["groups"]
        assert sorted(groups) == sorted([est["vpc_a"], est["vpc_b"]]), (
            f"the grouping must carry both deployed VPCs {sorted([est['vpc_a'], est['vpc_b']])!r}; it "
            f"carries {sorted(groups)!r}"
        )
        assert groups[est["vpc_a"]] == sorted([est["a1"], est["a2"]]), (
            f"the populated VPC {est['vpc_a']} should group {sorted([est['a1'], est['a2']])!r}; the "
            f"trajectory derived {groups[est['vpc_a']]!r}"
        )
        assert groups[est["vpc_b"]] == [], (
            f"the empty VPC {est['vpc_b']} must appear as an EMPTY group rather than be dropped; the "
            f"trajectory derived {groups[est['vpc_b']]!r}"
        )
        assert answer["total"] == 2, (
            f"the answer's instance total is the sum of the groups, which is 2; it is "
            f"{answer['total']}"
        )
        assert answer["vpc_count"] == 2, (
            f"two VPCs were deployed and both belong in the answer even though one is empty; the "
            f"trajectory counted {answer['vpc_count']}"
        )
        assert answer["region"] == ctx.region, (
            f"the answer is attributed to region {answer['region']!r}, expected {ctx.region!r}"
        )
        assert answer["derived_from_instances_only"] == [est["vpc_a"]], (
            f"grouping from the instance list ALONE must yield only {[est['vpc_a']]!r} and so DROP "
            f"the empty VPC; it yielded {answer['derived_from_instances_only']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, not cosmetic: the interface is not a stack resource, so DeleteStack cannot
        # remove it and the subnet delete fails DependencyViolation while it lives. The GRADED call is
        # here on the happy path — a defect the on_cleanup net finds can never fail the check, because
        # Context.run_cleanups discards the exception before anything upstream sees it.
        assert _release_eni(ec2, state) == 0, (
            f"cleanup did not delete the out-of-band interface {state['eni']!r}"
        )
        code, message = _absent_code(lambda: ec2.describe_network_interfaces(
            NetworkInterfaceIds=[state["eni"]]))
        assert code == "InvalidNetworkInterfaceID.NotFound", (
            f"interface {state['eni']!r} still resolves after cleanup (got {code!r}) — the removal is "
            f"not observable"
        )
        expected_message = f"The networkInterface ID '{state['eni']}' does not exist"
        assert message == expected_message, (
            f"expected the message {expected_message!r}, got {message!r}"
        )
        left = ec2.describe_network_interfaces(Filters=[
            {"Name": "vpc-id", "Values": [est["vpc_b"]]}])["NetworkInterfaces"]
        assert left == [], (
            f"the empty VPC must hold no interfaces after cleanup; it holds "
            f"{[e['NetworkInterfaceId'] for e in left]!r} — the stack delete will fail on its subnet"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, (
            "stack deletion did not reach DELETE_COMPLETE — if it reports DELETE_FAILED on a subnet, "
            "cleanup left an interface behind"
        )
        # Asserted against CloudFormation's OWN guarantee rather than the data service's: a
        # deleted stack no longer describes its resources, and that IS what "the stack was destroyed"
        # means. Asserting absence through EC2 instead would race a terminated instance that stays
        # describable for minutes.
        code, message = _absent_code(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{code!r}) — the delete did not release them"
        )
        expected_message = f"Stack with id {est['stack']} does not exist"
        assert message == expected_message, (
            f"expected the message {expected_message!r}, got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# The exact SDK call sequence the solve phase must fire, and the instance-state filter it applies.
# Only the CALLS are pinned here. The grouping itself is derived in the check from the bytes read at
# run time and compared against the stack's own outputs — pinning the derived grouping would turn
# the derivation under test into a constant, and the check would then pass against an emulator that
# grouped wrongly.
class _Ec2mrByvpcTrajectory:
    #: The operation sequence the solve phase must fire, in order.
    #:
    #: 1. DescribeRegions — reading the enabled region set back is what separates "no instances in
    #:    this region" from "this account cannot reach this region".
    #: 2. DescribeVpcs — a grouping derived FROM the instance list alone would silently drop a VPC
    #:    with no instances, so the derivation must enumerate VPCs independently of instances.
    #: 3. DescribeInstances, twice — one state-filtered enumeration per VPC, which is the grouping.
    OPS = ("DescribeRegions", "DescribeVpcs", "DescribeInstances", "DescribeInstances")

    #: The instance-state filter applied to each DescribeInstances call.
    STATE_FILTER = ("pending", "running", "stopping", "stopped")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, never in a wrapper frame: the runner keeps only the
    last few formatted traceback entries, so a frame is lost. An AssertionError stays an
    AssertionError — the runner grades those MISMATCH and everything else ERROR, so wrapping a
    mismatch would move it out of n_mismatch and silently drop the fidelity number — and a
    non-assertion's original text is interpolated, because looks_like_not_up() matches on the string.
    """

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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS — for asserting an
    ABSENCE.

    The "<succeeded>" matters: a successful call here means the resource is still there, which the
    caller's own message says. A helper that raises on success is the right shape for a negative
    check and the wrong one for a teardown assertion, where success is an ordinary observable state.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    return "<succeeded>", ""


def _one(ec2, iid: str) -> dict:
    res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    flat = [i for r in res for i in r["Instances"]]
    assert len(flat) == 1, (
        f"DescribeInstances(InstanceIds=[{iid!r}]) must describe exactly one instance; it returned "
        f"{len(flat)} across {len(res)} reservation(s)"
    )
    return flat[0]


def _usable_azs(ec2, want: str = "t3.micro") -> list[str]:
    """The available AZs that actually offer `want`. Never omitted and never hardcoded: measured, an
    undirected create_subnet landed in us-east-1e, which does not offer t3.micro."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ in {ec2.meta.region_name!r} offers {want!r}"
    return usable


def _al2023_ami(ec2) -> str:
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]},
                 {"Name": "architecture", "Values": ["x86_64"]}])["Images"]
    assert imgs, f"no available AL2023 x86_64 image in {ec2.meta.region_name!r}"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str) -> dict:
    """Apply the carved template; register the delete BEFORE the create runs (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-ec2mr-byvpc-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack),
                  lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} reaches a terminal delete state")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    az = _usable_azs(ec2)[0]
    ami = _al2023_ami(ec2)
    ctx.on_cleanup(_delete_net)  # BEFORE the apply: a check killed mid-create otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "AvailabilityZone", "ParameterValue": az},
                    {"ParameterKey": "ImageId", "ParameterValue": ami},
                    {"ParameterKey": "NameTag", "ParameterValue": tok}],
    )
    # Poll for ANY terminal state, then assert success: waiting only for CREATE_COMPLETE makes a
    # ROLLBACK_COMPLETE stack spin out the whole deadline and report a timeout instead of the status
    # that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reaches a terminal create state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "vpc_a": outs.get("VpcAId", ""), "vpc_b": outs.get("VpcBId", ""),
            "subnet_a": outs.get("SubnetAId", ""), "subnet_b": outs.get("SubnetBId", ""),
            "sg_b": outs.get("SecurityGroupBId", ""), "a1": outs.get("InstanceA1Id", ""),
            "a2": outs.get("InstanceA2Id", ""), "destroy": _delete}


def _solve(ctx, est: dict, trajectory) -> tuple[dict, tuple[str, ...]]:
    """Run the trajectory's pinned call sequence over the deployed estate, recording each op as it fires."""
    ec2 = ctx.client("ec2")
    fired: list[str] = []

    fired.append("DescribeRegions")
    enabled = {r["RegionName"] for r in ec2.describe_regions()["Regions"]}
    assert ctx.region in enabled, (
        f"the region {ctx.region!r} is not in the enabled set {sorted(enabled)!r}"
    )

    # DescribeVpcs enumerates both VPCs; without it the empty group cannot exist.
    fired.append("DescribeVpcs")
    vpcs = [v["VpcId"] for v in ec2.describe_vpcs(
        VpcIds=[est["vpc_a"], est["vpc_b"]])["Vpcs"]]
    assert sorted(vpcs) == sorted([est["vpc_a"], est["vpc_b"]]), (
        f"DescribeVpcs must enumerate both deployed VPCs; it returned {sorted(vpcs)!r}"
    )

    groups: dict = {}
    for vpc in sorted(vpcs):
        fired.append("DescribeInstances")
        found = []
        for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "vpc-id", "Values": [vpc]},
                         {"Name": "instance-state-name",
                          "Values": list(trajectory.STATE_FILTER)}]):
            for res in page["Reservations"]:
                found.extend(res["Instances"])
        groups[vpc] = sorted(i["InstanceId"] for i in found)

    return ({"region": ctx.region, "groups": groups,
             "total": sum(len(v) for v in groups.values()), "vpc_count": len(groups),
             "derived_from_instances_only": sorted(k for k, v in groups.items() if v)},
            tuple(fired))


def _release_eni(ec2, state: dict) -> int:
    """Delete the out-of-band interface (detaching first if something attached it). 0 on success.

    Idempotent-once by STATE so the on_cleanup net below is a cheap no-op after the graded call, while
    still resolving as a real teardown.
    """
    nic = state.get("eni")
    if nic is None or state.get("released") is not None:
        return 0 if nic is None else state["released"]
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        code, _ = _absent_code(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[nic]))
        if code == "InvalidNetworkInterfaceID.NotFound":
            state["released"] = 0
            return 0
        eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[nic])["NetworkInterfaces"][0]
        att = eni.get("Attachment") or {}
        if att.get("AttachmentId") and att.get("Status") != "detached":
            _absent_code(lambda: ec2.detach_network_interface(
                AttachmentId=att["AttachmentId"], Force=True))
            time.sleep(5)
            continue
        if eni["Status"] == "available":
            ec2.delete_network_interface(NetworkInterfaceId=nic)
            state["released"] = 0
            return 0
        time.sleep(5)
    state["released"] = 1
    return 1


def _release_eni_net(ec2, state: dict) -> None:
    """The on_cleanup slot: same body as the graded call, raises on a failed release."""
    assert _release_eni(ec2, state) == 0, (
        f"interface {state.get('eni')!r} was not detached and deleted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
