"""e2e-count-windows-server-managed-nodes-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-count-windows-server-managed-nodes-lifecycle"

GROUP = "deploy-e2e-lifecycle"

SERVICES = ["ec2", "ssm"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "w22n-managed-node-fleet" / "template.json"

#: Agent registration of all four nodes after CREATE_COMPLETE. Declared above 300 s so the suite's
#: per-check budget is lifted; a node that never registers is a FAIL.
_SSM_ONLINE_DEADLINE_S = 900

#: Termination propagation into SSM. Measured: a terminated node left DescribeInstanceInformation
#: within 21 s and its inventory record read Terminated within 31 s.
_DROP_DEADLINE_S = 300


@tags("axis:happy-path", "cap:c5", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys a four-node Windows/Linux CloudFormation fleet and waits for every SSM agent to register.

    Requires SSM's own platform predicate to count exactly the Windows Server 2022 node, not the Windows Server 2016 node or the Ubuntu 22.04 node whose PlatformVersion also carries "22".

    Terminating every node must empty both the count and the managed-node list, and destroying the stack must fully release it.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        nodes = est["nodes"]
        assert sorted(nodes) == sorted(trajectory.ROLES), (
            f"the stack must export one node per role {sorted(trajectory.ROLES)!r}; Outputs were "
            f"{est['outputs']!r}"
        )
        assert all(v.startswith("i-") for v in nodes.values()), nodes
        registered = _wait_online(ctx, list(nodes.values()))
        assert sorted(registered) == sorted(nodes.values()), registered
        role_of = {iid: role for role, iid in nodes.items()}
        platform = {role_of[i]: (v["PlatformType"], v["PlatformName"], v["PlatformVersion"])
                    for i, v in registered.items()}
        assert platform["windows-2022-full"][:2] == (
            "Windows", "Microsoft Windows Server 2022 Datacenter"), platform
        assert platform["windows-2016-full"][:2] == (
            "Windows", "Microsoft Windows Server 2016 Datacenter"), platform
        assert platform["ubuntu-22-04"] == ("Linux", "Ubuntu", "22.04"), platform
        assert platform["amazon-linux-2023"] == ("Linux", "Amazon Linux", "2023"), platform

    with j.phase("solve"):
        answer, fired = _solve(ctx, set(nodes.values()))
        # This exact SDK call sequence must be sufficient; nothing outside it may fire.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["count"] == trajectory.EXPECTED_COUNT, (
            f"the task's answer over this estate is {trajectory.EXPECTED_COUNT}; the trajectory "
            f"counted {answer['count']} ({answer['selected']!r})"
        )
        assert answer["selected"] == [nodes["windows-2022-full"]], (
            f"the counted node must be the Windows Server 2022 node {nodes['windows-2022-full']!r}, "
            f"got {answer['selected']!r}"
        )
        assert answer["windows"] == sorted([nodes["windows-2022-full"],
                                            nodes["windows-2016-full"]]), (
            f"the PlatformType conjunct alone selects both Windows nodes; got {answer['windows']!r}"
        )
        assert nodes["ubuntu-22-04"] not in answer["selected"], (
            "the Ubuntu 22.04 node must not count although its PlatformVersion carries '22'"
        )

    with j.phase("cleanup"):
        # The graded release: terminate the four nodes and require SSM's view to follow. CloudFormation
        # would terminate them itself in phase 4, where nothing could assert the managed-node list.
        assert _terminate(ctx, list(nodes.values())) is True, (
            f"cleanup did not terminate {sorted(nodes.values())!r}"
        )
        gone = _poll(
            lambda: (sorted(_listed(ctx, nodes.values())), _inventory_status(ctx, nodes.values())),
            lambda v: v[0] == [] and set(v[1].values()) == {"Terminated"}
            and len(v[1]) == len(nodes),
            timeout_s=_DROP_DEADLINE_S, interval_s=10.0,
            description="terminated nodes leaving the managed-node list",
        )
        assert gone[0] == [], f"terminated nodes still listed as managed: {gone[0]!r}"
        assert gone[1] == {iid: "Terminated" for iid in nodes.values()}, gone[1]
        after, _ = _solve(ctx, set(nodes.values()))
        assert after["count"] == 0, (
            f"with every node terminated the task's answer must be 0, got {after!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee and BY NAME: the stack-id form keeps
        # describing deleted resources, and a terminated instance keeps describing for an hour.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert (code, message) == (
            "ValidationError", f"Stack with id {est['stack']} does not exist"
        ), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{(code, message)!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _Trajectory:
    """The solve sequence: every SDK operation it issues, in first-issue order."""

    OPS = (("ssm", "DescribeInstanceInformation"),)

    #: The equivalent AWS CLI invocation, kept for reference; nothing here executes it.
    UPSTREAM_ARGV = (
        ("aws", "ssm", "describe-instance-information", "--region", "$REGION",
         "--query",
         "length(InstanceInformationList[?PlatformType=='Windows' && contains(PlatformName, '2022')])",
         "--output", "text"),
    )

    #: The roles the carved stack deploys, and the answer over them.
    ROLES = ("amazon-linux-2023", "ubuntu-22-04", "windows-2022-full", "windows-2016-full")
    EXPECTED_COUNT = 1


def _solve(ctx, fleet: set) -> tuple[dict, tuple]:
    """Run the fixed SDK sequence: the WHOLE paginated listing, the predicate client-side.

    Intersected with this run's fleet so another check's node in the same account cannot move the
    count. The derivation stays live: the platform fields are read at run time, never frozen.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ssm", "DescribeInstanceInformation")
    listing = []
    for page in ctx.client("ssm").get_paginator("describe_instance_information").paginate():
        listing.extend(page["InstanceInformationList"])
    mine = [i for i in listing if i["InstanceId"] in fleet]
    windows = sorted(i["InstanceId"] for i in mine if i.get("PlatformType") == "Windows")
    selected = sorted(i["InstanceId"] for i in mine
                      if i.get("PlatformType") == "Windows" and "2022" in (i.get("PlatformName") or ""))
    return {"count": len(selected), "selected": selected, "windows": windows}, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE, not a wrapper frame. An AssertionError stays an AssertionError (those grade
    MISMATCH, everything else ERROR) and a non-assertion's original text is interpolated."""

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


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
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


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _usable_az(ctx, instance_types) -> str:
    """An available AZ offering every instance type the template launches. An AZ name is a
    per-account alias, so a literal would be a different zone in the next account."""
    ec2 = ctx.client("ec2")
    offered = None
    for itype in instance_types:
        here = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
        offered = here if offered is None else offered & here
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in (offered or set()))
    assert usable, f"no available AZ in {ctx.region!r} offers {instance_types!r}"
    return usable[0]


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete before the create and return the estate."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-w22n-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by state, so a repeated call still reflects a real destroy, not a no-op."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=1200.0, interval_s=10.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "FleetTag", "ParameterValue": stack},
                    {"ParameterKey": "InstanceAz",
                     "ParameterValue": _usable_az(ctx, ("t3.micro", "t3.medium"))}])
    # Poll for ANY terminal state, then assert on success.
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=1200.0, interval_s=10.0,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    nodes = {
        "amazon-linux-2023": outs.get("AmazonLinux2023NodeId", ""),
        "ubuntu-22-04": outs.get("Ubuntu2204NodeId", ""),
        "windows-2022-full": outs.get("Windows2022NodeId", ""),
        "windows-2016-full": outs.get("Windows2016NodeId", ""),
    }
    return {"stack": stack, "outputs": outs, "nodes": {k: v for k, v in nodes.items() if v},
            "destroy": _delete}


def _listed(ctx, ids) -> dict:
    """{id: InstanceInformation} for the given ids, server-side filtered and paginated."""
    out = {}
    for page in ctx.client("ssm").get_paginator("describe_instance_information").paginate(
            Filters=[{"Key": "InstanceIds", "Values": list(ids)}]):
        for info in page["InstanceInformationList"]:
            out[info["InstanceId"]] = info
    return out


def _wait_online(ctx, ids: list) -> dict:
    """Poll SSM until every node is a managed node with PingStatus Online. Never a sleep."""
    return _poll(
        lambda: _listed(ctx, ids),
        lambda got: set(got) == set(ids) and all(v.get("PingStatus") == "Online"
                                                 for v in got.values()),
        timeout_s=_SSM_ONLINE_DEADLINE_S, interval_s=10.0,
        description=f"nodes {sorted(ids)!r} registering Online",
    )


def _inventory_status(ctx, ids) -> dict:
    ents = ctx.client("ssm").get_inventory(Filters=[
        {"Key": "AWS:InstanceInformation.InstanceId", "Values": list(ids), "Type": "Equal"}
    ])["Entities"]
    out = {}
    for e in ents:
        rows = e["Data"].get("AWS:InstanceInformation", {}).get("Content", [])
        out[e["Id"]] = rows[0].get("InstanceStatus") if rows else None
    return out


def _terminate(ctx, ids: list) -> bool:
    ec2 = ctx.client("ec2")
    ec2.terminate_instances(InstanceIds=ids)
    states = _poll(
        lambda: sorted({i["State"]["Name"]
                        for r in ec2.describe_instances(InstanceIds=ids)["Reservations"]
                        for i in r["Instances"]}),
        lambda s: s == ["terminated"], timeout_s=600.0, interval_s=10.0,
        description=f"instances {ids!r} terminated",
    )
    return states == ["terminated"]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
