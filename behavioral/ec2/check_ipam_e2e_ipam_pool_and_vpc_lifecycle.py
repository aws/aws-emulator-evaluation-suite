"""ipam-e2e-ipam-pool-and-vpc-lifecycle."""

from __future__ import annotations

import contextlib
import ipaddress
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-e2e-ipam-pool-and-vpc-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject under test; CloudFormation is only the deploy/destroy front end.
SERVICES = ["ec2"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ipam-private-pool-estate" / "template.json"

_STACK_DEADLINE_S = 600.0
_STATE_DEADLINE_S = 240.0


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "concern:e2e",
      "concern:representation", "plane:control", "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """Deploy an IPAM estate by CloudFormation, grow it outside the stack, then tear both down.

    A regional pool and VPC built outside the stack must be released before the stack's own delete
    can deprovision its top-level CIDR and remove the IPAM.
    """
    trajectory = _Trajectory
    ec2 = ctx.client("ec2")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["ipam"] and est["pool"], f"the stack produced no IPAM/pool outputs: {est!r}"
        ipam = ec2.describe_ipams(IpamIds=[est["ipam"]])["Ipams"][0]
        assert (ipam["Tier"], ipam["State"], ipam["ScopeCount"]) == (
            "advanced", "create-complete", 4), (
            f"the deployed IPAM reads tier/state/scopes "
            f"{(ipam['Tier'], ipam['State'], ipam['ScopeCount'])!r}"
        )
        scope_types = sorted(
            s["IpamScopeType"] for s in ec2.describe_ipam_scopes(
                IpamScopeIds=[est["private_scope"], est["public_scope"]])["IpamScopes"])
        assert scope_types == ["private", "private"], (
            f"the two custom scopes are typed {scope_types!r}; a custom scope is always private, "
            f"whatever the stack calls it"
        )
        cidrs = [(c["Cidr"], c["State"]) for c in _pool_cidrs(ec2, est["pool"])]
        assert cidrs == [("10.0.0.0/8", "provisioned")], (
            f"the stack's ProvisionedCidrs settled as {cidrs!r}"
        )

    made: dict[str, str] = {}
    with j.phase("solve"):
        ctx.on_cleanup(lambda: _drop_solve_net(ec2, made))  # BEFORE anything solve creates
        fired = _solve(ctx, est["pool"], made, trajectory)
        # The exact call sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert made.get("scope") == est["private_scope"], (
            f"the trajectory derived scope {made.get('scope')!r} from the pool ARN; the stack's "
            f"pool lives in {est['private_scope']!r}"
        )
        # Walk allocations from the SEEDED pool down to a VPC.
        found = _walk_to_vpc(ec2, est["pool"], set())
        assert found == made["vpc"], (
            f"the recursive allocation walk from {est['pool']!r} found {found!r}, the trajectory "
            f"created {made['vpc']!r}"
        )
        vpc = _poll(lambda: ec2.describe_vpcs(VpcIds=[made["vpc"]])["Vpcs"][0],
                    lambda v: v["State"] == "available", timeout_s=120.0,
                    description=f"{made['vpc']} available")
        vnet = ipaddress.ip_network(vpc["CidrBlock"])
        cnet = ipaddress.ip_network(made["child_cidr"])
        assert vnet.prefixlen == trajectory.VPC_NETMASK and vnet.subnet_of(cnet), (
            f"the VPC's {vnet} is not a /{trajectory.VPC_NETMASK} inside the regional pool's {cnet}"
        )
        assert cnet.prefixlen == trajectory.CHILD_NETMASK and cnet.subnet_of(
            ipaddress.ip_network("10.0.0.0/8")), f"the regional pool got {cnet}"

    with j.phase("cleanup"):
        # LOAD-BEARING: the stack's delete must deprovision 10.0.0.0/8 from the seeded pool, which
        # IPAM refuses while the solve's regional pool still holds a block of it. Cascade the
        # regional pool while the VPC is alive — deleting the VPC first leaves its allocation
        # behind for 15+ minutes (measured), and the pool cannot go until it is released.
        assert _drop_solve(ec2, made) == 0, f"cleanup did not remove what solve made: {made!r}"
        left = _poll(lambda: _allocations(ec2, est["pool"]), lambda a: a == [],
                     timeout_s=_STATE_DEADLINE_S, interval_s=5.0,
                     description="the seeded pool releasing the regional pool's block")
        assert left == [], f"the seeded pool still lists allocations after cleanup: {left!r}"
        code = _absent_code(lambda: ec2.describe_vpcs(VpcIds=[made["vpc"]]))
        assert code == "InvalidVpcID.NotFound", (
            f"the solve's VPC {made['vpc']!r} still describes after cleanup (got {code!r})"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's OWN guarantee, by the stack NAME (the StackId form succeeds after
        # DELETE_COMPLETE and would fail against correct AWS).
        err = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: "
            f"expected {want!r}, got {err!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the graded trajectory =====
# The scope id is read off the pool's ARN at run time and the CIDRs IPAM hands out are read back,
# never pasted in, because those are what an emulator could get wrong; the call sequence and its
# other arguments are fixed, so a target skipping or reordering a call still produces matching ids.
class _Trajectory:
    """Named constants for the call sequence a correct solve fires and the sizes it picks."""

    #: Ordered, de-duplicated (service, operation) pairs the solve must fire, in this order.
    OPS = (
        ("ec2", "DescribeIpamPools"),
        ("ec2", "CreateIpamPool"),
        ("ec2", "ProvisionIpamPoolCidr"),
        ("ec2", "GetIpamPoolCidrs"),
        ("ec2", "CreateVpc"),
    )
    CHILD_DESCRIPTION = "regional pool for vpcs"
    CHILD_NETMASK = 16
    VPC_NETMASK = 24


def _solve(ctx, pool_id: str, made: dict, trajectory) -> tuple:
    """Replay the graded trajectory; return the ops it fired. Records what it made into `made`."""
    ec2 = ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(name: str) -> None:
        if ("ec2", name) not in fired:
            fired.append(("ec2", name))

    op("DescribeIpamPools")
    pools = ec2.describe_ipam_pools(
        Filters=[{"Name": "ipam-pool-id", "Values": [pool_id]}])["IpamPools"]
    assert len(pools) == 1, f"the ipam-pool-id filter returned {pools!r}"
    made["scope"] = pools[0]["IpamScopeArn"].rsplit("/", 1)[-1]

    op("CreateIpamPool")
    child = ec2.create_ipam_pool(
        IpamScopeId=made["scope"], SourceIpamPoolId=pool_id, Locale=ctx.region,
        AddressFamily="ipv4", Description=trajectory.CHILD_DESCRIPTION)["IpamPool"]["IpamPoolId"]
    made["child"] = child
    op("DescribeIpamPools")
    state = _poll(lambda: ec2.describe_ipam_pools(IpamPoolIds=[child])["IpamPools"][0]["State"],
                  lambda s: s != "create-in-progress", timeout_s=_STATE_DEADLINE_S,
                  description=f"pool {child} settled")
    assert state == "create-complete", f"the regional pool settled at {state!r}"

    op("ProvisionIpamPoolCidr")
    cidr_id = ec2.provision_ipam_pool_cidr(
        IpamPoolId=child, NetmaskLength=trajectory.CHILD_NETMASK)["IpamPoolCidr"]["IpamPoolCidrId"]
    op("GetIpamPoolCidrs")
    rec = _poll(lambda: next((c for c in _pool_cidrs(ec2, child)
                              if c.get("IpamPoolCidrId") == cidr_id), None),
                lambda c: c is not None and not c["State"].startswith("pending-"),
                timeout_s=_STATE_DEADLINE_S, description=f"pool cidr {cidr_id} settled")
    assert rec["State"] == "provisioned", f"the regional /16 settled at {rec!r}"
    made["child_cidr"] = rec["Cidr"]

    op("CreateVpc")
    name = ctx.unique_name("sim2real-scn-ipam-vpc-")
    vpc = ec2.create_vpc(
        Ipv4IpamPoolId=child, Ipv4NetmaskLength=trajectory.VPC_NETMASK,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Vpc"]
    made["vpc"] = vpc["VpcId"]
    return tuple(fired)


def _walk_to_vpc(ec2, pool_id: str, seen: set):
    """The derivation: recurse through ipam-pool allocations to a vpc one."""
    if pool_id in seen:
        return None
    seen.add(pool_id)
    deadline = time.monotonic() + 120.0
    while True:
        allocs = _allocations(ec2, pool_id)
        if allocs or time.monotonic() > deadline:
            break
        time.sleep(3.0)
    for alloc in allocs:
        kind, rid = alloc.get("ResourceType"), alloc.get("ResourceId")
        if kind == "vpc" and rid:
            return rid
        if kind == "ipam-pool" and rid:
            hit = _walk_to_vpc(ec2, rid, seen)
            if hit:
                return hit
    return None


def _drop_solve(ec2, made: dict) -> int:
    """Idempotent-once by STATE: cascade the regional pool (VPC still alive), then the VPC."""
    if made.get("dropped"):
        return 0
    child = made.get("child")
    if child:
        try:
            ec2.delete_ipam_pool(IpamPoolId=child, Cascade=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIpamPoolId.NotFound":
                raise
        try:
            _poll(lambda: _pool_gone(ec2, child), lambda g: g, timeout_s=_STATE_DEADLINE_S,
                  interval_s=5.0, description=f"regional pool {child} deleted")
        except AssertionError as exc:
            print(f"{exc}", file=sys.stderr)
            return 1
    vpc = made.get("vpc")
    if vpc:
        try:
            ec2.delete_vpc(VpcId=vpc)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                raise
    made["dropped"] = "yes"
    return 0


def _drop_solve_net(ec2, made: dict) -> None:
    """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
    try:
        if _drop_solve(ec2, made) != 0:
            raise RuntimeError(f"solve resources {made!r} not fully removed")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidIpamPoolId.NotFound", "InvalidVpcID.NotFound")
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"solve teardown raised {type(exc).__name__}: {exc}") from exc


def _pool_gone(ec2, pool_id: str) -> bool:
    try:
        found = ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"]
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "InvalidIpamPoolId.NotFound"
    return not found or found[0]["State"] == "delete-complete"


# ===== plumbing (self-contained) =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE: an AssertionError stays an AssertionError (graded
    MISMATCH), and a non-assertion's original text is interpolated (the not-up signal reads it).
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
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s: float, interval_s: float = 3.0,
          description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _pool_cidrs(ec2, pool_id: str) -> list[dict]:
    out: list[dict] = []
    kwargs = {"IpamPoolId": pool_id}
    while True:
        page = ec2.get_ipam_pool_cidrs(**kwargs)
        out.extend(page.get("IpamPoolCidrs") or [])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _allocations(ec2, pool_id: str) -> list[dict]:
    out: list[dict] = []
    kwargs = {"IpamPoolId": pool_id}
    while True:
        page = ec2.get_ipam_pool_allocations(**kwargs)
        out.extend(page.get("IpamPoolAllocations") or [])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete before the create so a killed run doesn't strand it."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-scn-ipam-e2e-")
    state: dict = {"deleted": None, "ipam": ""}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: stack delete, then a cascade of the IPAM if the stack left it."""
        rc = 1
        try:
            rc = _delete()
            if rc != 0:
                raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")
        finally:
            if rc != 0 and state["ipam"]:
                try:
                    ec2.delete_ipam(IpamId=state["ipam"], Cascade=True)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
                        raise

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "EstateName", "ParameterValue": stack}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    state["ipam"] = outs.get("IPAMId", "")
    return {"stack": stack, "ipam": outs.get("IPAMId", ""), "pool": outs.get("PrivatePoolId", ""),
            "private_scope": outs.get("PrivateScopeId", ""),
            "public_scope": outs.get("PublicScopeId", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
