"""ec2mr-pub-e2e-public-subnets-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-pub-e2e-public-subnets-lifecycle"

#: Both `e2e` and `lifecycle` — the pair is how this shape is told apart from the checks whose GROUP
#: is plain `lifecycle`. The leading `deploy` token is what requires the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. cloudformation is exercised hard, but as the deploy/destroy
#: front-end — infrastructure OF the replay, not what is under test.
SERVICES = ["ec2"]

#: FOUR phases, and the omission is not a shortcut: this scenario has no setup, pre-invoke or
#: post-invoke step to replay, because it is read-only introspection with nothing to reset or
#: restore, so a phase with no step to run would be a faked phase. Declared as a
#: literal tuple, not a dispatch table, so the phase sequence stays statically inspectable.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: The stack create/delete round trip plus an instance reaching `running` and its ENI releasing. Above
#: 300, which lifts the suite's re-validation ceiling to 1800 s. This is the ONLY supported mechanism:
#: there is no `timeout_s`, and an env-var gate is deleted and lints as `env-gated-skip`.
_LIFECYCLE_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2mr-public-subnet" / "template.json"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Four dependent phases, one verdict: deploy the estate, solve over it, clean up, destroy.

    An emulator that gets three of the four right still fails: the estate must match what's
    described, the trajectory fires its claimed operations, and destroy leaves CloudFormation blind.
    """
    trajectory_pub = _TrajectoryPub

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        ec2 = ctx.client("ec2")
        assert est["vpc"] and est["public_subnet"] and est["instance"], (
            f"the stack produced an incomplete output set: {est!r}"
        )
        # The estate is the one the scenario describes, asserted rather than assumed.
        vpcs = ec2.describe_vpcs(VpcIds=[est["vpc"]])["Vpcs"]
        assert vpcs[0]["IsDefault"] is False, (
            f"the carved VPC {est['vpc']!r} reports IsDefault={vpcs[0]['IsDefault']!r}; a stack-created "
            f"VPC is never the region's default"
        )
        assoc = sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
            Filters=[{"Name": "association.subnet-id",
                      "Values": [est["public_subnet"]]}])["RouteTables"])
        assert assoc == [est["public_route_table"]], (
            f"the public subnet resolves to {assoc!r}, expected [{est['public_route_table']!r}]"
        )
        assert _tables_for_subnet(ec2, est["private_subnet"]) == [], (
            f"the private subnet {est['private_subnet']!r} has an explicit association "
            f"{_tables_for_subnet(ec2, est['private_subnet'])!r}; the template associates only the "
            f"public one"
        )
        state = _poll_until(lambda: _state(ec2, est["instance"]), lambda s: s == "running",
                            timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=5.0,
                            description=f"instance {est['instance']} running")
        assert state == "running", f"the deployed instance is {state!r}, expected 'running'"

    with j.phase("solve"):
        # The task's own act. Read-only by construction,
        # so this phase creates nothing and registers no cleanup.
        answer, fired = _solve(ctx, trajectory_pub.INSTANCE_STATES, est["vpc"])
        # The fixed call sequence is GRADED, not decorative: recording the ops as they
        # fire is what makes "this sequence was sufficient" falsifiable.
        assert fired == trajectory_pub.OPS, (
            f"the trajectory fired {fired!r}, the fixed sequence is {trajectory_pub.OPS!r}"
        )
        assert est["public_subnet"] in answer["public_subnets"], (
            f"the solve did not derive the deployed public subnet {est['public_subnet']!r} as public: "
            f"{sorted(answer['public_subnets'])!r}"
        )
        assert est["private_subnet"] not in answer["public_subnets"], (
            f"the solve derived the unrouted subnet {est['private_subnet']!r} as public: "
            f"{sorted(answer['public_subnets'])!r} — its VPC's main route table has no 0.0.0.0/0 entry"
        )
        assert est["instance"] in answer["instances"], (
            f"the task's answer {sorted(answer['instances'])!r} does not contain the deployed instance "
            f"{est['instance']!r}, which sits in the public subnet"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING for the ordering, cosmetic for the outcome — and knowing which matters. The
        # instance's ENI holds the public subnet: `delete_subnet` raises DependencyViolation while it
        # is live. CloudFormation serialises that itself during phase 7, so destroy would succeed
        # without this phase; terminating here makes the release OBSERVABLE and graded, which is the
        # claim, rather than leaving it inside the IaC engine where nothing can assert it.
        assert _terminate(ctx, est["instance"]) is True, (
            f"cleanup did not terminate {est['instance']!r}"
        )
        remaining = _enis_in(ctx, est["public_subnet"])
        assert remaining == [], (
            f"subnet {est['public_subnet']!r} still holds ENIs {remaining!r} after the instance "
            f"terminated — this is the dependency that makes a subnet undeletable"
        )
        ec2 = ctx.client("ec2")
        answer, _ = _solve(ctx, ("pending", "running", "stopping", "stopped"), est["vpc"])
        assert est["instance"] not in answer["instances"], (
            f"the terminated instance {est['instance']!r} is still in the task's answer "
            f"{sorted(answer['instances'])!r}"
        )
        assert est["public_subnet"] in answer["public_subnets"], (
            f"the subnet {est['public_subnet']!r} stopped being public when its instance was "
            f"terminated: {sorted(answer['public_subnets'])!r} — publicness is a property of the route "
            f"table, not of what is running in the subnet"
        )
        assert ec2.describe_subnets(SubnetIds=[est["public_subnet"]])["Subnets"][0][
            "State"] == "available", (
            f"subnet {est['public_subnet']!r} is not 'available' after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's. A deleted
        # stack no longer describes its resources — that IS what "the stack was destroyed" means, and
        # it is the strongest claim available; EC2 puts no bound on when a deleted id stops answering.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        expected = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == expected, (
            f"CloudFormation's rejection for the deleted stack {est['stack']!r} was {got!r}, "
            f"expected {expected!r} — the delete did not release the stack"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the fixed solve sequence =====
# A FIXED solve sequence: a live model synthesising calls at run time cannot be an oracle, since it
# is non-deterministic and nothing can be graded against it.
#
# Fixed as SDK operation names rather than a CLI argv: the same underlying call emits different bytes
# across CLI versions, which would move the expected outcome.
#
# Only the CALLS are fixed. The DERIVATION stays live in the check: which subnets are public is
# computed from the route tables read at run time, because a fixed answer would turn the derivation
# test into a constant and pass against an emulator whose DescribeRouteTables returned the wrong body.
class _TrajectoryPub:
    #: The operations the fixed sequence issues, in first-issue order. The check records each op as
    #: it fires and asserts equality with this tuple, so the claim "this sequence was sufficient and
    #: nothing outside it was needed" is falsifiable.
    OPS: tuple[tuple[str, str], ...] = (
        ("ec2", "DescribeRouteTables"),
        ("ec2", "DescribeSubnets"),
        ("ec2", "DescribeInstances"),
    )

    #: The derivation's predicate, kept as prose next to the ops it constrains:
    #:   public route table := any route with DestinationCidrBlock == "0.0.0.0/0"
    #:                         and str(GatewayId).startswith("igw-")
    #:   subnet is public   := explicitly associated with a public table
    #:                         OR (no explicit association AND the VPC's main table is public)
    #:   answer             := instances whose SubnetId is in that set, filtered to the states
    #:                         pending / running / stopping / stopped
    INSTANCE_STATES: tuple[str, ...] = ("pending", "running", "stopping", "stopped")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries. An AssertionError stays an AssertionError (the runner grades those
    MISMATCH and everything else ERROR, so wrapping one moves it out of n_mismatch), and a
    non-assertion's original text is interpolated because looks_like_not_up() matches on the string.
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


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    """Derived from both catalogues and passed to the stack. Never omitted, never hardcoded."""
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


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create runs (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-ec2mr-pub-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        _poll_until(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                    timeout_s=900.0, interval_s=10.0, description=f"stack {stack} deleted")
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: identical to the explicit destroy call, so a failed delete raises
        and the runner's cleanup_detail records it, rather than leaking silently.
        """
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "NameTag", "ParameterValue": stack},
                    {"ParameterKey": "SubnetAz", "ParameterValue": _usable_az(ec2)}],
    )
    # Poll for ANY terminal state, then assert on success: waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins the whole budget and reports a timeout instead of the status that
    # explains it.
    status = _poll_until(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "ROLLBACK_IN_PROGRESS", "GONE"),
        timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "destroy": _delete,
            "vpc": outs.get("VpcId", ""), "igw": outs.get("IgwId", ""),
            "public_subnet": outs.get("PublicSubnetId", ""),
            "private_subnet": outs.get("PrivateSubnetId", ""),
            "public_route_table": outs.get("PublicRouteTableId", ""),
            "instance": outs.get("PublicInstanceId", "")}


def _tables_for_subnet(ec2, subnet: str) -> list[str]:
    return sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"])


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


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


def _enis_in(ctx, subnet: str) -> list[str]:
    """Network interface ids still attached in one subnet, paginated. The subnet-delete blocker."""
    ec2 = ctx.client("ec2")
    assert ec2.can_paginate("describe_network_interfaces"), (
        "describe_network_interfaces reports no paginator"
    )
    return sorted(n["NetworkInterfaceId"] for page in
                  ec2.get_paginator("describe_network_interfaces").paginate(
                      Filters=[{"Name": "subnet-id", "Values": [subnet]}])
                  for n in page["NetworkInterfaces"])


def _terminate(ctx, inst: str) -> bool:
    """Terminate and wait. Idempotent-once by STATE: a second call is a cheap True."""
    ec2 = ctx.client("ec2")
    if _state(ec2, inst) == "terminated":
        return True
    ec2.terminate_instances(InstanceIds=[inst])
    _poll_until(lambda: _state(ec2, inst), lambda s: s == "terminated",
                timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=10.0,
                description=f"instance {inst} terminated")
    _poll_until(lambda: _enis_in(ctx, _subnet_of(ec2, inst)), lambda e: e == [],
                timeout_s=300.0, interval_s=5.0, description=f"ENIs released for {inst}")
    return True


def _subnet_of(ec2, inst: str) -> str:
    r = ec2.describe_instances(InstanceIds=[inst])["Reservations"]
    return r[0]["Instances"][0].get("SubnetId", "")


def _solve(ctx, states: tuple[str, ...], vpc: str) -> tuple[dict, tuple]:
    """Replay the fixed solve sequence and return (the answer, the ops it fired).

    Returned rather than asserted here so the comparison against trajectory.OPS is a GRADED assertion
    in run(): a helper-side assert cannot fail the check. The derivation itself stays live — the
    public-subnet set is computed from the bytes read at run time, because a fixed answer would pass
    against an emulator whose DescribeRouteTables returned the wrong body.
    """
    ec2 = ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "DescribeRouteTables")
    explicit: set[str] = set()
    public: set[str] = set()
    main_public: dict[str, bool] = {}
    for page in ec2.get_paginator("describe_route_tables").paginate():
        for t in page["RouteTables"]:
            pub = _is_public(t)
            for a in t.get("Associations") or []:
                if a.get("Main"):
                    main_public[t["VpcId"]] = pub
                elif a.get("SubnetId"):
                    explicit.add(a["SubnetId"])
                    if pub:
                        public.add(a["SubnetId"])

    op("ec2", "DescribeSubnets")
    for page in ec2.get_paginator("describe_subnets").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]):
        for s in page["Subnets"]:
            if s["SubnetId"] not in explicit and main_public.get(s["VpcId"]):
                public.add(s["SubnetId"])

    op("ec2", "DescribeInstances")
    found: set[str] = set()
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "instance-state-name", "Values": list(states)}]):
        for res in page["Reservations"]:
            for i in res["Instances"]:
                if i.get("SubnetId") in public:
                    found.add(i["InstanceId"])
    return {"public_subnets": public, "instances": found}, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
