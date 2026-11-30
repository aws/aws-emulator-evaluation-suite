"""ec2mr-inv-e2e-all-regions-instance-inventory-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-inv-e2e-all-regions-instance-inventory-lifecycle"

#: Both `e2e` and `lifecycle` — the pair the check lint keys on. The leading `deploy` token is what makes
#: the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service. CloudFormation is exercised hard, but as the deploy/destroy FRONT-END of
#: the replay, not as what is under test.
SERVICES = ["ec2"]

#: Execution order as a literal a gate can `ast.literal_eval`, entered through `with`
#: blocks — deliberately NOT a dispatch table, whose `PHASE_FNS[p](ctx)` is an ast.Subscript that
#: `gate_scenario._callee` cannot resolve, which would silently disable the check lint on this very file.
#:
#: FOUR phases, not seven, and every omission is a phase with nothing to do rather than a shortcut:
#:   * `setup`      — has NO seeding step. Its only Custom::
#:                    resource creates an AMI from an instance the same stack creates, which is a
#:                    PROPERTY of a resource this template makes and therefore belongs to `deploy`
#:                    even if it were separable; a setup phase needs seeding through a
#:                    SEPARATE resource or script.
#:   * `pre_invoke` — read-only introspection with no mutation to reset, so there is nothing
#:                    for pre_invoke to do.
#:   * `post_invoke`— likewise absent. Nothing is mutated, so there is nothing to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: The check's operating regions: a stable set across which the inventory's attribution claim holds.
#: Region names are stable global identifiers, unlike AZ names, which are derived per region below.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")

#: Declares this check's poll budget in the form `_SECONDS_DECLARATION_RE` recognises, which is what
#: lifts `_check_timeout_for`'s `slow` term — and therefore the whole suite's wrapper — to 1800 s.
#: Three concurrent CloudFormation stacks each carrying a VPC, an internet gateway and an instance take
#: minutes to reach CREATE_COMPLETE and minutes more to delete.
_STACK_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2_region_inventory" / "template.json"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Three region estates deploy, a frozen DescribeRegions+DescribeInstances trajectory attributes
    each region's own instance and nothing else, cleanup terminates every instance, and destroy makes
    CloudFormation itself stop describing the resources — in three regions at once.
    """
    trajectory = _TrajectoryInventory

    assert trajectory.REGIONS == _REGIONS, (
        f"_TrajectoryInventory.REGIONS is {trajectory.REGIONS!r} but this check drives {_REGIONS!r}"
    )

    token = ctx.unique_name("sim2real-mrinv-e2e-")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        estates = _deploy_all(ctx, token)
        assert sorted(estates) == sorted(_REGIONS), (
            f"deploy produced estates for {sorted(estates)!r}, expected {sorted(_REGIONS)!r}"
        )
        ids = {r: estates[r]["instance"] for r in _REGIONS}
        # Names the offending regions rather than testing the truthiness of the whole mapping: a bare
        # `all(...)` reports only that something was empty, which on a three-region deploy is the one
        # fact you already know.
        blank = sorted(r for r, v in ids.items() if not v)
        assert blank == [], (
            f"the stacks in {blank!r} produced no InstanceId output; the outputs were {ids!r}"
        )
        assert len(set(ids.values())) == len(_REGIONS), (
            f"the three region stacks reported overlapping instance ids: {ids!r}"
        )
        for region in _REGIONS:
            e = ctx.client("ec2", region=region)
            inst = _instances(e, InstanceIds=[ids[region]])
            assert len(inst) == 1, (
                f"{region}: DescribeInstances for {ids[region]!r} returned {len(inst)} instances"
            )
            az = inst[0]["Placement"]["AvailabilityZone"]
            assert az.startswith(region), (
                f"{region}: stack instance {ids[region]!r} reports AvailabilityZone {az!r}"
            )
            assert inst[0]["VpcId"] == estates[region]["vpc"], (
                f"{region}: instance {ids[region]!r} is in VPC {inst[0]['VpcId']!r}, but the stack "
                f"created {estates[region]['vpc']!r}"
            )

    with j.phase("solve"):
        # The trajectory's CALLS are frozen; the derivation is live. `answer` is computed from what the
        # API returns, never from the stack outputs, so an emulator whose DescribeInstances lies fails
        # here rather than passing on a value the check already knew.
        answer, fired = _solve(ctx, token, trajectory)

        # The frozen sequence is GRADED, not decorative: this is the claim that these two
        # operations were sufficient and that nothing outside them was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(_REGIONS), (
            f"the trajectory reported regions {sorted(answer)!r}, expected {sorted(_REGIONS)!r}"
        )
        for region in _REGIONS:
            assert answer[region] == [ids[region]], (
                f"{region}: the trajectory answered {answer[region]!r}, expected [{ids[region]!r}] — "
                f"the region's own stack instance and nothing else"
            )
        # Attribution, not a total: the same six-way comparison the ground truth's phrasing encodes.
        for region in _REGIONS:
            foreign = [i for r, v in answer.items() if r != region for i in v]
            assert not set(answer[region]) & set(foreign), (
                f"{region}'s answer {answer[region]!r} overlaps another region's {foreign!r}; the "
                f"per-region sweep is reading one merged instance store"
            )
        flat = sorted(i for v in answer.values() for i in v)
        assert flat == sorted(ids.values()), (
            f"the flattened answer is {flat!r}, expected {sorted(ids.values())!r}"
        )

    with j.phase("cleanup"):
        # What the pre-destroy pass does BEFORE deleting the stack: terminate every instance in each
        # region and wait for instance-terminated. Honest about its status — this is a DETERMINISM
        # measure, not a hard gate on phase 4. CloudFormation would terminate these instances itself
        # while deleting the stack; pre-terminating avoids depending on CFN's own ordering, since an
        # instance's ENI is what makes a subnet delete fail with DependencyViolation.
        terminated = _cleanup_all(ctx, estates)
        assert sorted(terminated) == sorted(_REGIONS), (
            f"cleanup reported {sorted(terminated)!r}, expected every region"
        )
        for region in _REGIONS:
            assert terminated[region] == "terminated", (
                f"{region}: instance {ids[region]!r} reached {terminated[region]!r}, not 'terminated'"
            )
        # Observable, and observable per region: the live-state filter the task uses now returns
        # nothing anywhere, while the instances remain describable — which separates "terminated" from
        # "forgotten".
        for region in _REGIONS:
            e = ctx.client("ec2", region=region)
            live = _instances(e, Filters=[
                {"Name": "tag:sim2real-probe", "Values": [token]},
                {"Name": "instance-state-name", "Values": list(trajectory.LIVE_STATES)}])
            assert live == [], (
                f"{region}: the live-state filter still returns "
                f"{[i['InstanceId'] for i in live]!r} after cleanup"
            )
            still = _instances(e, Filters=[{"Name": "tag:sim2real-probe", "Values": [token]}])
            assert [i["InstanceId"] for i in still] == [ids[region]], (
                f"{region}: the terminated instance must remain describable; the unfiltered sweep "
                f"returned {[i['InstanceId'] for i in still]!r}"
            )

    with j.phase("destroy"):
        for region in _REGIONS:
            rc = estates[region]["destroy"]()
            assert rc == 0, (
                f"{region}: stack {estates[region]['stack']!r} deletion did not reach DELETE_COMPLETE "
                f"(rc={rc})"
            )
        # Asserted against CloudFormation's OWN guarantee, never through the data service. A
        # deleted stack no longer describes its resources, and that IS what "the stack was destroyed"
        # means; EC2 by contrast keeps a terminated instance describable for about an hour, so its
        # absence is not promptly assertable and asserting it would make a correct teardown read as a
        # fidelity failure.
        for region in _REGIONS:
            stack = estates[region]["stack"]
            got = _absent(lambda s=stack, r=region: ctx.client(
                "cloudformation", region=r).describe_stack_resources(StackName=s))
            assert got == ("ValidationError", f"Stack with id {stack} does not exist"), (
                f"{region}: CloudFormation still describes resources for the deleted stack {stack!r} "
                f"(got {got!r}) — the delete did not release them"
            )
        for region in _REGIONS:
            assert estates[region]["destroy"]() == 0, (
                f"{region}: a second destroy must be a clean no-op"
            )


# ===== self-contained plumbing =====
# ===== the pinned trajectory =====
# The FROZEN solve sequence for the all-regions instance inventory.
#
# Synthesised once, verified against real AWS, then frozen. A live model synthesising calls at run time
# cannot be an oracle, because nothing can be graded against a non-deterministic sequence.
#
# `OPS` is the ORDERED sequence of distinct operations, first issue only. The check records each op as
# it fires and asserts equality, which is what makes the claim "this sequence was sufficient and
# nothing outside it was needed" falsifiable.
class _TrajectoryInventory:
    #: (service, OperationName) in first-issue order.
    OPS = (
        ("ec2", "DescribeRegions"),
        ("ec2", "DescribeInstances"),
    )

    #: The check's operating regions, which the derivation must visit in full. Region names are stable
    #: global identifiers; nothing here freezes a per-account physical mapping.
    REGIONS = ("us-east-1", "us-west-1", "us-west-2")

    #: The instance states the derivation admits. `terminated` and `shutting-down` are deliberately
    #: absent: an inventory of "my instances" excludes the ones that no longer exist, and EC2 keeps
    #: terminated instances describable for about an hour after the fact.
    LIVE_STATES = ("pending", "running", "stopping", "stopped")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. An AssertionError stays an AssertionError, because
    the runner grades those MISMATCH and everything else ERROR, and wrapping one would move it out of
    n_mismatch; a non-assertion's original text is interpolated, because the "emulator never came up"
    signal is derived from the detail string.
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=4.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _instances(e, **kw) -> list[dict]:
    """Every instance matching kw, flattened out of Reservations, paginated."""
    out: list[dict] = []
    if e.can_paginate("describe_instances"):
        for page in e.get_paginator("describe_instances").paginate(**kw):
            out.extend(i for r in page["Reservations"] for i in r["Instances"])
        return out
    token = None
    while True:
        resp = e.describe_instances(**({**kw, "NextToken": token} if token else kw))
        out.extend(i for r in resp["Reservations"] for i in r["Instances"])
        token = resp.get("NextToken")
        if not token:
            return out


def _ami(e) -> str:
    """The newest Amazon-owned AL2023 minimal x86_64 AMI in this client's region."""
    imgs = e.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, "no available Amazon-owned al2023 minimal x86_64 AMI in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _usable_az(e, want="t3.micro") -> str:
    """A zone that is available AND offers `want`.

    Both catalogues are load-bearing: offerings do not report zone STATE and zones do not report
    instance types. CloudFormation cannot express this intersection, which is why the template takes
    the zone as a parameter rather than reaching for `Fn::GetAZs`.
    """
    offered = {o["Location"] for o in e.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in e.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _deploy_all(ctx, token: str) -> dict:
    """Create one stack per region CONCURRENTLY, then poll each to a terminal state.

    Concurrent because three serial VPC-plus-instance stacks would spend most of the budget waiting,
    and because the whole point of the phase is that the three region estates stand up together.
    """
    ctx.verify_account_safety()
    body = TEMPLATE.read_text()
    estates: dict[str, dict] = {}

    for region in _REGIONS:
        estates[region] = _create_one(ctx, region, token, body)

    for region in _REGIONS:
        est = estates[region]
        status = _poll(
            lambda r=region, s=est["stack"]: _stack_status(ctx, r, s),
            lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                            "ROLLBACK_FAILED", "ROLLBACK_IN_PROGRESS", "GONE"),
            timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
            description=f"{region}: stack {est['stack']} reached a terminal state")
        assert status == "CREATE_COMPLETE", (
            f"{region}: stack {est['stack']!r} reached {status!r}, not CREATE_COMPLETE — read its "
            f"stack events for the resource that failed"
        )
        outs = {o["OutputKey"]: o["OutputValue"] for o in ctx.client(
            "cloudformation", region=region).describe_stacks(
                StackName=est["stack"])["Stacks"][0].get("Outputs", [])}
        est["instance"] = outs.get("InstanceId", "")
        est["vpc"] = outs.get("VpcId", "")
        est["subnet"] = outs.get("PublicSubnetId", "")
    return estates


def _create_one(ctx, region: str, token: str, body: str) -> dict:
    """Register the delete BEFORE the create (the check lint) and issue an async create_stack."""
    cfn = ctx.client("cloudformation", region=region)
    e = ctx.client("ec2", region=region)
    stack = ctx.unique_name("sim2real-mrinv-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, region, stack),
                  lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
                  description=f"{region}: stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, region, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, and raises on a failed delete so it is recorded."""
        rc = _delete()
        assert rc == 0, f"{region}: stack {stack} did not reach DELETE_COMPLETE (rc={rc})"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=body,
        Parameters=[
            {"ParameterKey": "Token", "ParameterValue": token},
            {"ParameterKey": "ImageId", "ParameterValue": _ami(e)},
            {"ParameterKey": "AvailabilityZone", "ParameterValue": _usable_az(e)},
        ],
        Tags=[{"Key": "sim2real-probe", "Value": token}],
    )
    return {"stack": stack, "destroy": _delete, "instance": "", "vpc": "", "subnet": ""}


def _stack_status(ctx, region: str, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation", region=region).describe_stacks(
            StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _solve(ctx, token: str, trajectory) -> tuple[dict, tuple]:
    """Replay the pinned call sequence and return (region -> instance ids, the ops it fired).

    Returned rather than asserted here so the comparison against `trajectory.OPS` is a GRADED assertion
    in run(): a helper-side assert cannot fail the check.

    The derivation stays live — which regions to visit comes from DescribeRegions at run time and the
    per-region ids come from DescribeInstances, so an emulator that answers either wrongly fails here.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "DescribeRegions")
    enabled = {r["RegionName"] for r in ctx.client("ec2").describe_regions()["Regions"]}
    targets = [r for r in trajectory.REGIONS if r in enabled]
    assert targets == list(trajectory.REGIONS), (
        f"DescribeRegions reports {sorted(enabled)!r}, which does not enable every scenario region "
        f"{list(trajectory.REGIONS)!r} — the sweep cannot cover the estate"
    )

    answer: dict[str, list[str]] = {}
    for region in targets:
        e = ctx.client("ec2", region=region)
        op("ec2", "DescribeInstances")
        found = _poll(
            lambda e=e: sorted(i["InstanceId"] for i in _instances(e, Filters=[
                {"Name": "tag:sim2real-probe", "Values": [token]},
                {"Name": "instance-state-name", "Values": list(trajectory.LIVE_STATES)}])),
            lambda got: len(got) == 1,
            timeout_s=180.0,
            description=f"{region} reports exactly one live tagged instance",
        )
        answer[region] = found
    return answer, tuple(fired)


def _cleanup_all(ctx, estates: dict) -> dict:
    """The pre-destroy pass: terminate each region's instance and wait for `terminated`.

    Graded on the happy path, which is where every teardown assertion has to live: `Context.run_cleanups`
    discards exceptions, so a defect found only by an on_cleanup net can never fail a check. The net for
    these instances is the stack's own `_delete_net`, registered before the create — terminating them
    here is the graded teardown, not the mechanism that stops them leaking.
    """
    for region, est in estates.items():
        if est["instance"]:
            ctx.client("ec2", region=region).terminate_instances(InstanceIds=[est["instance"]])
    out: dict[str, str] = {}
    for region, est in estates.items():
        if not est["instance"]:
            out[region] = "absent"
            continue
        out[region] = _poll(
            lambda r=region, i=est["instance"]: _instances(
                ctx.client("ec2", region=r), InstanceIds=[i])[0]["State"]["Name"],
            lambda s: s == "terminated",
            timeout_s=float(_STACK_DEADLINE_S), interval_s=8.0,
            description=f"{region}: {est['instance']} reaches terminated",
        )
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
