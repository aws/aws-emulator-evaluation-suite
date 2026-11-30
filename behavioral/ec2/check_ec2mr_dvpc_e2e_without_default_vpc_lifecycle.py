"""ec2mr-dvpc-e2e-without-default-vpc-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-e2e-without-default-vpc-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["ec2"]

#: THREE phases: the estate is read-only once deployed, so only deploy/cleanup/destroy exist to
#: replay; nothing computes a graded answer over it, so there is no separate solve step.
PHASES = ("deploy", "cleanup", "destroy")

#: Stack create/delete plus an instance reaching `running` and its ENI releasing. Above 300, which
#: lifts the suite's re-validation ceiling to 1800 s — the only supported mechanism.
_LIFECYCLE_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2mr-non-default-vpc" / "template.json"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a non-default VPC with a running instance, terminate the instance and confirm its
    subnet's ENI releases only once CloudFormation's own stack delete reaches it, then destroy the
    stack and confirm CloudFormation can no longer describe it."""
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        ec2 = ctx.client("ec2")
        assert est["vpc"] and est["subnet"] and est["instance"], (
            f"the stack produced an incomplete output set: {est!r}"
        )
        described = ec2.describe_vpcs(VpcIds=[est["vpc"]])["Vpcs"][0]
        assert described["IsDefault"] is False, (
            f"the deployed VPC {est['vpc']!r} reports IsDefault={described['IsDefault']!r}; the estate "
            f"this task is about is a NON-default VPC, so the whole replay is meaningless if this is "
            f"not False"
        )
        state = _poll_until(lambda: _state(ec2, est["instance"]), lambda s: s == "running",
                            timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=5.0,
                            description=f"instance {est['instance']} running")
        assert state == "running", f"the deployed instance is {state!r}, expected 'running'"

    with j.phase("cleanup"):
        # Cosmetic for the OUTCOME, load-bearing for the ORDERING, and knowing which matters: the
        # instance's ENI holds the subnet, so `delete_subnet` raises DependencyViolation while it is
        # live. CloudFormation serialises that itself in the destroy phase, so destroy would succeed
        # without this phase; terminating here makes the release observable and GRADED instead of
        # hidden inside the IaC engine where nothing can assert it.
        assert _terminate(ctx, est["instance"], est["subnet"]) is True, (
            f"cleanup did not terminate {est['instance']!r}"
        )
        assert _enis_in(ctx, est["subnet"]) == [], (
            f"subnet {est['subnet']!r} still holds ENIs {_enis_in(ctx, est['subnet'])!r} after the "
            f"instance terminated — this is the dependency that makes a subnet undeletable"
        )
        # Terminating the instance must not perturb the VPC's own classification.
        assert ctx.client("ec2").describe_vpcs(VpcIds=[est["vpc"]])["Vpcs"][0][
            "IsDefault"] is False, (
            f"VPC {est['vpc']!r} changed its IsDefault flag during cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's OWN guarantee, never the data service's: EC2 puts no bound on when a
        # deleted id stops answering, and asserting absence through it makes a correct teardown read as
        # a fidelity failure.
        code, message = _absent(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert (code, message) == (
            "ValidationError", f"Stack with id {est['stack']} does not exist",
        ), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got "
            f"{(code, message)!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ----- self-contained helpers below ----- #
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError — the runner grades those MISMATCH and everything else ERROR, so wrapping one moves
    it out of n_mismatch — and a non-assertion's original text is interpolated, because the
    "emulator never came up" signal is derived from the detail string.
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


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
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
    """Apply the carved template; register the delete BEFORE the create runs; return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-ec2mr-dvpc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll_until(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                        timeout_s=900.0, interval_s=10.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: raises if the stack does not reach DELETE_COMPLETE."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "NameTag", "ParameterValue": stack},
                    {"ParameterKey": "SubnetAz", "ParameterValue": _usable_az(ec2)}],
    )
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
    return {"stack": stack, "destroy": _delete, "vpc": outs.get("VpcId", ""),
            "subnet": outs.get("SubnetId", ""), "instance": outs.get("InstanceId", "")}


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
    """Network interface ids still in one subnet, paginated. The subnet-delete blocker."""
    ec2 = ctx.client("ec2")
    assert ec2.can_paginate("describe_network_interfaces"), (
        "describe_network_interfaces reports no paginator"
    )
    return sorted(n["NetworkInterfaceId"] for page in
                  ec2.get_paginator("describe_network_interfaces").paginate(
                      Filters=[{"Name": "subnet-id", "Values": [subnet]}])
                  for n in page["NetworkInterfaces"])


def _terminate(ctx, inst: str, subnet: str) -> bool:
    """Terminate, then wait for BOTH observables. Idempotent-once by STATE.

    Two eventually-consistent views of one state — the instance's own `State.Name` and the subnet's
    ENI list — do not converge together, so both are polled rather than one being taken as the barrier
    for the other.
    """
    ec2 = ctx.client("ec2")
    if _state(ec2, inst) == "terminated" and _enis_in(ctx, subnet) == []:
        return True
    ec2.terminate_instances(InstanceIds=[inst])
    _poll_until(lambda: (_state(ec2, inst), _enis_in(ctx, subnet)),
                lambda pair: pair[0] == "terminated" and pair[1] == [],
                timeout_s=float(_LIFECYCLE_DEADLINE_S), interval_s=10.0,
                description=f"instance {inst} terminated and subnet {subnet} ENI-free")
    return True


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
