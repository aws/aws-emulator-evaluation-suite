"""ec2mr-inv2-e2e-ssh-reachable-instances-lifecycle."""

from __future__ import annotations

import contextlib
import ipaddress
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-inv2-e2e-ssh-reachable-instances-lifecycle"

#: Both `e2e` and `lifecycle` — the pair the check lint keys on. The leading `deploy` token is what makes
#: the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The subject service. CloudFormation is the deploy/destroy front-end of the replay, not under test.
SERVICES = ["ec2"]

#: Execution order as a literal, entered through `with` blocks — never a dispatch
#: table, whose subscripted callee would silently disable the check lint.
#:
#: FOUR phases; each omission is a phase with nothing to do:
#:   * `setup`       — the estate is wholly the template's; nothing is seeded through a separate step.
#:   * `pre_invoke`  — the task is read-only introspection with no pre-invoke hook.
#:   * `post_invoke` — likewise absent: nothing is mutated, so nothing is restored.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: The check's operating regions. The first carries the reachability matrix; the other two each carry
#: one public-IP instance behind a closed group, so the region sweep has something to exclude there.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")
_MATRIX_REGION = "us-east-1"

#: [SAFETY] The source range standing in for "the internet": TEST-NET-2 (RFC 5737), which is not
#: routed on the public internet. The reachability conjunction is the same computation for any source
#: range, and a check never opens a port to every address, so no instance here is ever reachable.
_SOURCE_CIDR = "198.51.100.0/24"
_SSH_PORT = 22

#: Declares this check's poll budget so `_check_timeout_for`'s `slow` term lifts the suite to 1800 s:
#: three concurrent stacks, one carrying six instances, take minutes to create and minutes to delete.
_STACK_DEADLINE_S = 900

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2mr_ssh_reachability_estate" / "template.json"

#: The matrix region's instances by role, and the ONE reachability term each decoy fails.
_REACHABLE = ("SshInstanceId", "LaunchTemplateInstanceId")
_DECOYS = {
    "NoPublicIpInstanceId": {"public_ip"},
    "NoRouteInstanceId": {"igw_route"},
    "WebOnlyInstanceId": {"ssh_open"},
    "PlainInstanceId": {"ssh_open"},
}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Three region estates deploy, a frozen region sweep resolves SSH reachability (running, public
    IPv4, subnet routed to an internet gateway, tcp/22 open to the source) to exactly the two open
    instances, excluding decoys that each fail one term, and cleanup and destroy release everything.
    """
    trajectory = _TrajectorySshReachability

    assert trajectory.REGIONS == _REGIONS, (
        f"_TrajectorySshReachability.REGIONS is {trajectory.REGIONS!r} but this check drives "
        f"{_REGIONS!r}"
    )

    token = ctx.unique_name("sim2real-mrssh-e2e-")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        estates = _deploy_all(ctx, token)
        assert sorted(estates) == sorted(_REGIONS), (
            f"deploy produced estates for {sorted(estates)!r}, expected {sorted(_REGIONS)!r}"
        )
        roles = estates[_MATRIX_REGION]["outputs"]
        want_keys = sorted((*_REACHABLE, *_DECOYS))
        blank = [k for k in want_keys if not roles.get(k)]
        assert blank == [], (
            f"{_MATRIX_REGION}: the stack produced no output for {blank!r}; outputs were "
            f"{sorted(roles)!r}"
        )
        matrix_ids = [roles[k] for k in want_keys]
        assert len(set(matrix_ids)) == len(want_keys), (
            f"{_MATRIX_REGION}: {len(want_keys)} instance outputs name only "
            f"{len(set(matrix_ids))} distinct instances"
        )
        for region in _REGIONS:
            plain = estates[region]["outputs"].get("PlainInstanceId", "")
            assert plain, f"{region}: the stack produced no PlainInstanceId output"
            estates[region]["ids"] = (
                matrix_ids if region == _MATRIX_REGION else [plain]
            )
        # Every instance is in its own region's VPC, and every one has reached `running`: the
        # derivation below is only meaningful against a settled estate.
        for region in _REGIONS:
            e = ctx.client("ec2", region=region)
            ids = estates[region]["ids"]
            states = _poll(
                lambda e=e, ids=ids: {i["InstanceId"]: i["State"]["Name"]
                                      for i in _instances(e, InstanceIds=ids)},
                lambda got, ids=ids: sorted(got) == sorted(ids)
                and all(s == "running" for s in got.values()),
                timeout_s=300.0, interval_s=8.0,
                description=f"{region}: every stack instance reaches running")
            assert set(states.values()) == {"running"}, f"{region}: states {states!r}"
            for inst in _instances(e, InstanceIds=ids):
                assert inst["VpcId"] == estates[region]["outputs"]["VpcId"], (
                    f"{region}: an instance is in VPC {inst['VpcId']!r}, not the stack's own"
                )
                az = inst["Placement"]["AvailabilityZone"]
                assert az.startswith(region), f"{region}: an instance reports AZ {az!r}"

    with j.phase("solve"):
        # The trajectory's CALLS are frozen; the derivation is live, computed from what the API
        # returns and never from the stack outputs.
        answer, terms, fired = _solve(ctx, token, trajectory)

        # The frozen sequence is GRADED: these four operations were sufficient.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(_REGIONS), (
            f"the sweep reported regions {sorted(answer)!r}, expected {sorted(_REGIONS)!r}"
        )
        expected = sorted(roles[k] for k in _REACHABLE)
        assert answer[_MATRIX_REGION] == expected, (
            f"{_MATRIX_REGION}: SSH-reachable resolved to {len(answer[_MATRIX_REGION])} instance(s) "
            f"{answer[_MATRIX_REGION]!r}, expected exactly the SSH-open public instance and the "
            f"launch-template instance {expected!r}"
        )
        for region in _REGIONS:
            if region != _MATRIX_REGION:
                assert answer[region] == [], (
                    f"{region}: SSH-reachable resolved to {answer[region]!r}; the region's only "
                    f"instance is behind a group with no inbound rules"
                )
        # The negative, sharpened: every decoy was SEEN by the sweep (so its exclusion is not just
        # absence from the listing) and fails exactly the one term it was built to fail.
        for key, failing in _DECOYS.items():
            iid = roles[key]
            assert iid in terms, (
                f"{_MATRIX_REGION}: decoy {key} was not returned by the running-instance sweep at "
                f"all, so its exclusion proves nothing; swept {len(terms)} instance(s)"
            )
            failed = {t for t, ok in terms[iid].items() if not ok}
            assert failed == failing, (
                f"{_MATRIX_REGION}: decoy {key} fails terms {sorted(failed)!r}, expected exactly "
                f"{sorted(failing)!r} (terms {terms[iid]!r})"
            )
        for key in _REACHABLE:
            assert all(terms[roles[key]].values()), (
                f"{_MATRIX_REGION}: {key} must pass every term, got {terms[roles[key]]!r}"
            )
        for region in _REGIONS:
            if region != _MATRIX_REGION:
                plain = estates[region]["ids"][0]
                assert plain in terms, f"{region}: the plain instance was not swept"
                failed = {t for t, ok in terms[plain].items() if not ok}
                assert failed == {"ssh_open"}, (
                    f"{region}: the plain instance fails {sorted(failed)!r}, expected only "
                    f"['ssh_open'] — it is public, routed, and closed"
                )

    with j.phase("cleanup"):
        # Terminate every instance and wait for `terminated` before the stacks are deleted, so no
        # interface holds a subnet or group during destroy. Graded here, on the happy path, because
        # nothing reachable from on_cleanup can fail a check.
        terminated = _cleanup_all(ctx, estates)
        for region in _REGIONS:
            assert set(terminated[region].values()) == {"terminated"}, (
                f"{region}: instances reached {terminated[region]!r}, not all 'terminated'"
            )
        # Observable: the same derivation now resolves to nothing anywhere, while the instances
        # remain describable — which separates "terminated" from "forgotten".
        after, _, _ = _solve(ctx, token, trajectory)
        assert after == {r: [] for r in _REGIONS}, (
            f"after cleanup the sweep still resolves SSH-reachable instances: {after!r}"
        )
        for region in _REGIONS:
            still = _instances(ctx.client("ec2", region=region),
                               Filters=[{"Name": "tag:sim2real-probe", "Values": [token]}])
            assert sorted(i["InstanceId"] for i in still) == sorted(estates[region]["ids"]), (
                f"{region}: the terminated instances must remain describable; the tag sweep "
                f"returned {len(still)} of {len(estates[region]['ids'])}"
            )

    with j.phase("destroy"):
        for region in _REGIONS:
            rc = estates[region]["destroy"]()
            assert rc == 0, (
                f"{region}: stack {estates[region]['stack']!r} deletion did not reach "
                f"DELETE_COMPLETE (rc={rc})"
            )
        # Asserted against CloudFormation's own guarantee, by stack NAME: a deleted stack no
        # longer describes its resources. EC2 keeps terminated instances describable for a while.
        for region in _REGIONS:
            stack = estates[region]["stack"]
            got = _absent(lambda s=stack, r=region: ctx.client(
                "cloudformation", region=r).describe_stack_resources(StackName=s))
            assert got == ("ValidationError", f"Stack with id {stack} does not exist"), (
                f"{region}: CloudFormation still describes resources for the deleted stack "
                f"{stack!r} (got {got!r})"
            )
        for region in _REGIONS:
            assert estates[region]["destroy"]() == 0, (
                f"{region}: a second destroy must be a clean no-op"
            )


# ===== the pinned trajectory =====
# The FROZEN solve sequence. `OPS` is the ordered sequence of distinct operations, first issue only;
# the check records each op as it fires and asserts equality.
class _TrajectorySshReachability:
    #: (service, OperationName) in first-issue order.
    OPS = (
        ("ec2", "DescribeRegions"),
        ("ec2", "DescribeInstances"),
        ("ec2", "DescribeSecurityGroups"),
        ("ec2", "DescribeRouteTables"),
    )

    #: The regions the sweep must visit in full.
    REGIONS = ("us-east-1", "us-west-1", "us-west-2")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase rides in the exception MESSAGE. An AssertionError stays an AssertionError (graded
    MISMATCH); anything else becomes a _PhaseError that interpolates the original text.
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
    """A zone that is available AND offers `want`; neither catalogue alone says both."""
    offered = {o["Location"] for o in e.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [want]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in e.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {want!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _deploy_all(ctx, token: str) -> dict:
    """Create one stack per region CONCURRENTLY, then poll each to a terminal state."""
    ctx.verify_account_safety()
    body = TEMPLATE.read_text()
    estates: dict[str, dict] = {}

    for region in _REGIONS:
        profile = "ssh" if region == _MATRIX_REGION else "plain"
        estates[region] = _create_one(ctx, region, token, body, profile)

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
        est["outputs"] = {o["OutputKey"]: o["OutputValue"] for o in ctx.client(
            "cloudformation", region=region).describe_stacks(
                StackName=est["stack"])["Stacks"][0].get("Outputs", [])}
    return estates


def _create_one(ctx, region: str, token: str, body: str, profile: str) -> dict:
    """Register the delete BEFORE the create (the check lint) and issue an async create_stack."""
    cfn = ctx.client("cloudformation", region=region)
    e = ctx.client("ec2", region=region)
    stack = ctx.unique_name("sim2real-mrssh-e2e-")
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
            {"ParameterKey": "Profile", "ParameterValue": profile},
            {"ParameterKey": "SshSourceCidr", "ParameterValue": _SOURCE_CIDR},
            {"ParameterKey": "ImageId", "ParameterValue": _ami(e)},
            {"ParameterKey": "AvailabilityZone", "ParameterValue": _usable_az(e)},
        ],
        Tags=[{"Key": "sim2real-probe", "Value": token}],
    )
    return {"stack": stack, "destroy": _delete, "outputs": {}, "ids": []}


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


def _admits_ssh(group: dict, source) -> bool:
    """Whether one inbound permission admits tcp/22 from every address in `source`.

    Evaluated per permission: port and range must hold in the SAME rule, so a group opening web
    ports to the source and SSH only to the VPC is not SSH-open.
    """
    for perm in group.get("IpPermissions", []):
        proto = perm.get("IpProtocol")
        if proto == "-1":
            ports_ok = True
        elif proto in ("tcp", "6"):
            ports_ok = perm.get("FromPort", -1) <= _SSH_PORT <= perm.get("ToPort", -1)
        else:
            ports_ok = False
        if ports_ok and any(source.subnet_of(ipaddress.ip_network(r["CidrIp"]))
                            for r in perm.get("IpRanges", [])):
            return True
    return False


def _igw_routed(tables: list[dict], subnet: str, source) -> bool:
    """Whether the subnet's route table — its explicit association, else the VPC's main table —
    sends `source` to an internet gateway through an active route."""
    explicit = [t for t in tables
                if any(a.get("SubnetId") == subnet for a in t.get("Associations", []))]
    table = explicit or [t for t in tables
                         if any(a.get("Main") for a in t.get("Associations", []))]
    for t in table:
        for r in t.get("Routes", []):
            dest = r.get("DestinationCidrBlock")
            if (str(r.get("GatewayId", "")).startswith("igw-") and r.get("State") == "active"
                    and dest and source.subnet_of(ipaddress.ip_network(dest))):
                return True
    return False


def _solve(ctx, token: str, trajectory) -> tuple[dict, dict, tuple]:
    """Replay the pinned sequence; return (region -> reachable ids, id -> term verdicts, ops fired).

    Returned rather than asserted here so every comparison is a graded assertion in run(). Which
    regions to visit comes from DescribeRegions; the verdict for each instance is computed from
    DescribeInstances, DescribeSecurityGroups and DescribeRouteTables as they answer at run time.
    """
    fired: list[tuple[str, str]] = []
    source = ipaddress.ip_network(_SOURCE_CIDR)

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
    terms: dict[str, dict[str, bool]] = {}
    for region in targets:
        e = ctx.client("ec2", region=region)
        op("ec2", "DescribeInstances")
        running = _instances(e, Filters=[
            {"Name": "tag:sim2real-probe", "Values": [token]},
            {"Name": "instance-state-name", "Values": ["running"]}])
        gids = sorted({g["GroupId"] for i in running for g in i.get("SecurityGroups", [])})
        vpcs = sorted({i["VpcId"] for i in running if i.get("VpcId")})
        op("ec2", "DescribeSecurityGroups")
        groups = {g["GroupId"]: g for g in (
            e.describe_security_groups(GroupIds=gids)["SecurityGroups"] if gids else [])}
        op("ec2", "DescribeRouteTables")
        tables = e.describe_route_tables(
            Filters=[{"Name": "vpc-id", "Values": vpcs}])["RouteTables"] if vpcs else []
        hits = []
        for inst in running:
            verdict = {
                "public_ip": "PublicIpAddress" in inst,
                "igw_route": _igw_routed(
                    [t for t in tables if t["VpcId"] == inst.get("VpcId")],
                    inst.get("SubnetId", ""), source),
                "ssh_open": any(_admits_ssh(groups.get(g["GroupId"], {}), source)
                                for g in inst.get("SecurityGroups", [])),
            }
            terms[inst["InstanceId"]] = verdict
            if all(verdict.values()):
                hits.append(inst["InstanceId"])
        answer[region] = sorted(hits)
    return answer, terms, tuple(fired)


def _cleanup_all(ctx, estates: dict) -> dict:
    """The pre-destroy pass: terminate every region's instances and wait for `terminated`.

    The net for these instances is each stack's own `_delete_net`, registered before the create —
    terminating them here is the graded teardown, not the mechanism that stops them leaking.
    """
    for region, est in estates.items():
        if est["ids"]:
            ctx.client("ec2", region=region).terminate_instances(InstanceIds=est["ids"])
    out: dict[str, dict] = {}
    for region, est in estates.items():
        e = ctx.client("ec2", region=region)
        out[region] = _poll(
            lambda e=e, ids=est["ids"]: {i["InstanceId"]: i["State"]["Name"]
                                         for i in _instances(e, InstanceIds=ids)},
            lambda got: bool(got) and all(s == "terminated" for s in got.values()),
            timeout_s=float(_STACK_DEADLINE_S), interval_s=8.0,
            description=f"{region}: every stack instance reaches terminated",
        )
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
