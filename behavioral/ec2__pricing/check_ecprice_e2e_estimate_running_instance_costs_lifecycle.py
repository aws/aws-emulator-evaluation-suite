"""ecprice-e2e-estimate-running-instance-costs-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from collections import Counter
from pathlib import Path

from behavioral_harness import tags

CHECK = "ecprice-e2e-estimate-running-instance-costs-lifecycle"

#: Both `e2e` and `lifecycle` — the pair the check lint keys on. The leading `deploy` token is what makes
#: the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. CloudFormation is the deploy/destroy FRONT-END of the replay, not
#: what is under test.
SERVICES = ["ec2", "pricing"]

#: Execution order as a literal, entered through `with` blocks.
#:
#: FIVE phases. The omitted phases have nothing to do; they are not shortcuts:
#:   * `setup`       — nothing is seeded: the instances ARE the state, and creating them is
#:                     `deploy`.
#:   * `post_invoke` — the task is read-only, with nothing to restore.
#: `pre_invoke` computes the expected answer (the two answer placeholders) from live state
#: before the solve runs.
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

#: Stack create/delete budget, spelled so the suite budget derivation recognises it. A VPC, a subnet
#: and four instances (one Windows) take a few minutes each way.
_STACK_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ecprice-running-instance-estate" / "template.json"

#: What the carved template deploys, per (instanceType, OS). The derivation must reproduce it.
_FLEET = {("t3.micro", "Linux"): 1, ("t3.micro", "Windows"): 1, ("t3.nano", "Linux"): 2}


@tags("axis:happy-path", "cap:c5", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a mixed-OS fleet, price it by (type, OS) group, terminate it, destroy the stack.

    The grouped, SKU-backed estimate empties on termination while the instances stay describable,
    and destroy makes CloudFormation stop describing the stack's resources.
    """
    trajectory = _Trajectory
    token = ctx.unique_name("sim2real-ecprice-e2e-")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx, token)
        ids = est["instances"]
        blank = sorted(k for k, v in ids.items() if not v)
        assert blank == [], f"the stack produced no instance id for {blank!r}: {ids!r}"
        ec2 = ctx.client("ec2")
        running = _poll(lambda: _instances(ec2, Filters=_tagged(token, "running")),
                        lambda got: len(got) == len(ids), timeout_s=300.0,
                        description=f"{len(ids)} stack instances running")
        assert sorted(i["InstanceId"] for i in running) == sorted(ids.values()), (
            f"the running tagged set is {sorted(i['InstanceId'] for i in running)!r}, the stack "
            f"created {sorted(ids.values())!r}"
        )
        vpcs = sorted({i["VpcId"] for i in running})
        assert vpcs == [est["vpc"]], f"the fleet sits in VPCs {vpcs!r}, the stack made {est['vpc']!r}"

    with j.phase("pre_invoke"):
        # Paginated running sweep -> (type, OS) counts -> one MaxResults=1
        # price lookup per group -> the two answer placeholders. Run TWICE: a reference answer that
        # moves between two reads seconds apart cannot be a verifier input.
        first, combos, prices = _reference(ctx, token)
        second, _, _ = _reference(ctx, token)
        assert second == first, f"the reference is not stable: {second!r} != {first!r}"
        assert dict(combos) == _FLEET, (
            f"the running sweep groups to {dict(combos)!r}; the template deployed {_FLEET!r}"
        )
        zero = sorted(k for k, v in prices.items() if v <= 0)
        assert zero == [], (
            f"the reference priced {zero!r} at {[prices[k] for k in zero]!r}: the lookup "
            f"falls back to 0.0 when no SKU matches, which is a silently wrong answer"
        )
        assert prices[("t3.micro", "Windows")] > prices[("t3.micro", "Linux")], (
            f"Windows t3.micro must price above Linux t3.micro; got {prices!r}"
        )

    with j.phase("solve"):
        answer, rows, fired = _solve(ctx, token, trajectory)
        # The frozen sequence is GRADED: these two operations were sufficient and
        # nothing outside them was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        got = {(t, o): n for t, o, n, _ in rows}
        assert got == _FLEET, f"the trajectory grouped the fleet as {got!r}, expected {_FLEET!r}"
        # The judge's equivalence made exact: the trajectory's sentence carries the reference's
        # total and every breakdown entry, character for character.
        for key in ("total", "breakdown"):
            assert first[key] in answer, (
                f"the solved answer {answer!r} does not carry the reference {key} {first[key]!r}"
            )

    with j.phase("cleanup"):
        # The stack delete alone would terminate the fleet. Terminating first makes that effect
        # OBSERVABLE on its own: the estimate empties while the instances stay describable,
        # which separates "terminated" from "forgotten".
        ec2.terminate_instances(InstanceIds=sorted(ids.values()))
        states = _poll(lambda: {i["InstanceId"]: i["State"]["Name"]
                                for i in _instances(ec2, Filters=_tagged(token))},
                       lambda s: len(s) == len(ids) and set(s.values()) == {"terminated"},
                       timeout_s=float(_STACK_DEADLINE_S), interval_s=8.0,
                       description="the fleet terminated")
        assert sorted(states) == sorted(ids.values()), (
            f"the terminated fleet describes as {sorted(states)!r}, expected {sorted(ids.values())!r}"
        )
        after, combos_after, _ = _reference(ctx, token)
        assert dict(combos_after) == {}, f"the terminated fleet still prices as {dict(combos_after)!r}"
        assert after == {"total": "$0.0000", "breakdown": ""}, (
            f"the estimate over a terminated fleet is {after!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, f"stack {est['stack']!r} deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, by stack NAME: a deleted stack no longer
        # describes its resources. EC2 keeps terminated instances describable for about an hour, so
        # their absence is not promptly assertable.
        code, message = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        expected = f"Stack with id {est['stack']} does not exist"
        assert (code, message) == ("ValidationError", expected), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: "
            f"got ({code!r}, {message!r}), expected (\"ValidationError\", {expected!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the fixed operation sequence =====
# Verified against real AWS, then pinned as SDK operations rather than the CLI argv (argv would
# also pin the toolchain). The derivation stays live: the groups come from DescribeInstances and
# each price from GetProducts at run time.
class _Trajectory:
    #: (service, OperationName) in first-issue order.
    OPS = (
        ("ec2", "DescribeInstances"),
        ("pricing", "GetProducts"),
    )

    #: The fixed filters of the price lookup, besides type, OS and location.
    FIXED_FILTERS = (
        ("tenancy", "Shared"),
        ("preInstalledSw", "NA"),
        ("capacitystatus", "Used"),
        ("licenseModel", "No License required"),
    )

    #: The equivalent AWS CLI invocation, for reference only; NOT executed.
    UPSTREAM_ARGV = (
        ("aws", "ec2", "describe-instances", "--region", "<region>",
         "--filters", "Name=instance-state-name,Values=running",
         "--query", "Reservations[].Instances[].[InstanceType,Platform]", "--output", "text"),
        ("aws", "pricing", "get-products", "--region", "us-east-1", "--service-code", "AmazonEC2",
         "--filters", "Type=TERM_MATCH,Field=instanceType,Value=<type>",
         "Type=TERM_MATCH,Field=location,Value=<location>",
         "Type=TERM_MATCH,Field=operatingSystem,Value=<os>",
         "Type=TERM_MATCH,Field=tenancy,Value=Shared", "Type=TERM_MATCH,Field=preInstalledSw,Value=NA",
         "Type=TERM_MATCH,Field=capacitystatus,Value=Used",
         "Type=TERM_MATCH,Field=licenseModel,Value=No License required",
         "--max-results", "1", "--query", "PriceList[0]", "--output", "text"),
    )


# ===== self-contained helpers =====
#: The Price List Query API is served from us-east-1, not from most lease regions.
_PRICING_REGION = "us-east-1"

#: Region-pinned: the Pricing API's own fixed `location` attribute name for each EC2 region, not a
#: value this check or the account under test controls.
_LOCATION = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)",
    "us-west-2": "US West (Oregon)",
    "eu-west-1": "EU (Ireland)",
    "eu-central-1": "EU (Frankfurt)",
}


def _lookup(ctx, itype: str, os_name: str, fixed) -> float:
    """One price lookup: seven TERM_MATCH filters, MaxResults=1, first USD rate or 0.0."""
    assert ctx.region in _LOCATION, f"no pricing location name recorded for region {ctx.region!r}"
    filters = [{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in (
        ("instanceType", itype), ("location", _LOCATION[ctx.region]),
        ("operatingSystem", os_name), *fixed)]
    resp = ctx.client("pricing", region=_PRICING_REGION).get_products(
        ServiceCode="AmazonEC2", Filters=filters, MaxResults=1)
    for raw in resp["PriceList"]:
        for term in json.loads(raw)["terms"]["OnDemand"].values():
            for dim in term["priceDimensions"].values():
                return float(dim["pricePerUnit"]["USD"])
    return 0.0


def _format(rows) -> dict:
    """The answer's placeholder strings from (type, os, count, price) rows."""
    total = 0.0
    parts = []
    for itype, os_name, count, price in sorted(rows):
        sub = price * count
        total += sub
        parts.append(f"{count}x {itype} {os_name} @ ${price:.4f}/hr = ${sub:.4f}/hr")
    return {"total": f"${total:.4f}", "breakdown": " | ".join(parts)}


def _reference(ctx, token: str):
    """The expected answer, scoped to the check's tag. Returns (placeholders, counts, prices)."""
    combos: Counter = Counter()
    for inst in _instances(ctx.client("ec2"), Filters=_tagged(token, "running")):
        os_name = "Windows" if (inst.get("Platform") or "").lower() == "windows" else "Linux"
        combos[(inst["InstanceType"], os_name)] += 1
    prices = {k: _lookup(ctx, k[0], k[1], _Trajectory.FIXED_FILTERS) for k in sorted(combos)}
    rows = [(t, o, n, prices[(t, o)]) for (t, o), n in combos.items()]
    return _format(rows), combos, prices


def _solve(ctx, token: str, trajectory):
    """Replay the fixed operation sequence; return (answer sentence, rows, the ops it fired).

    Returned rather than asserted here so the comparisons are graded in run().
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "DescribeInstances")
    pairs = [(i["InstanceType"], i.get("Platform")) for i in _instances(
        ctx.client("ec2"), Filters=_tagged(token, "running"))]
    counts: Counter = Counter()
    for itype, platform in pairs:
        counts[(itype, "Windows" if (platform or "").lower() == "windows" else "Linux")] += 1
    rows = []
    for (itype, os_name), n in counts.items():
        op("pricing", "GetProducts")
        rows.append((itype, os_name, n, _lookup(ctx, itype, os_name, trajectory.FIXED_FILTERS)))
    out = _format(rows)
    answer = (f"The total estimated hourly on-demand cost of all running EC2 instances in "
              f"{ctx.region} is {out['total']}. Breakdown by instance type and operating system: "
              f"{out['breakdown']}.")
    return answer, rows, tuple(fired)


def _tagged(token: str, *states: str) -> list[dict]:
    f = [{"Name": "tag:sim2real-probe", "Values": [token]}]
    if states:
        f.append({"Name": "instance-state-name", "Values": list(states)})
    return f


def _instances(ec2, **kw) -> list[dict]:
    """Every instance matching kw, flattened out of Reservations, paginated."""
    out: list[dict] = []
    for page in ec2.get_paginator("describe_instances").paginate(**kw):
        out.extend(i for r in page["Reservations"] for i in r["Instances"])
    return out


def _ami(ec2, pattern: str) -> str:
    imgs = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": [pattern]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, f"no available Amazon-owned AMI matches {pattern!r} in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _usable_az(ec2, *types: str) -> str:
    """An available zone that offers every type in `types` (a zone CFN picks can lack one)."""
    offered = None
    for t in types:
        zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [t]}])["InstanceTypeOfferings"]}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in (offered or set()))
    assert usable, f"no available AZ offers {types!r}; offerings were {sorted(offered or [])!r}"
    return usable[0]


def _deploy(ctx, token: str) -> dict:
    """Register the delete BEFORE the create (the check lint), create the stack, poll to a terminal state."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-ecprice-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: a failed delete raises, so the runner records it in cleanup_detail."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack!r} did not reach DELETE_COMPLETE")

    params = {
        "Token": token,
        "ZoneName": _usable_az(ec2, "t3.nano", "t3.micro"),
        "LinuxImageId": _ami(ec2, "al2023-ami-minimal-*-x86_64"),
        "WindowsImageId": _ami(ec2, "Windows_Server-2022-English-Full-Base-*"),
    }
    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
        Tags=[{"Key": "sim2real-probe", "Value": token}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    instances = {k: outs.get(k, "") for k in ("NanoLinuxA", "NanoLinuxB", "MicroLinux", "MicroWindows")}
    return {"stack": stack, "vpc": outs.get("VpcId", ""), "instances": instances, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE: an AssertionError stays an AssertionError (graded
    MISMATCH), and a non-assertion's original text is interpolated (the "never came up" signal is
    derived from the detail string).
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
        """Printed from on_cleanup, so it survives a timeout."""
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


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
