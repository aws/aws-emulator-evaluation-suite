"""e2e-appstream-stack-with-streaming-vpce-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-appstream-stack-with-streaming-vpce-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from plain `lifecycle` GROUPs.
#: The leading `deploy` token is what makes the check lint require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. CloudFormation is the deploy/destroy front-end of the replay and is
#: not under test.
SERVICES = ["appstream", "ec2"]

#: Four phases, the floor, because that is what the task has:
#:   setup       -- omitted: scan.json's scenario.setup_scripts is [] and the task uses no scenario
#:                  stack at all (it works in the account's default VPC), so nothing is seeded.
#:   pre_invoke  -- omitted: the task ships no pre_invoke/ hook.
#:   post_invoke -- omitted: the task ships no post_invoke/ hook.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "asvpce-network" / "template.json"

#: Declared waits. A deadline over 300 s in the check's own source is what lifts the suite's
#: per-check budget; the endpoint delete alone was measured at 121 s.
_STACK_DEADLINE_S = 600.0
_VPCE_DELETE_DEADLINE_S = 420.0


class _Trajectory:
    """The reference solution's sequence, as SDK operations in first-issue order.

    Provenance only, executed by nobody: the reference CLI calls are
      aws ec2 describe-vpcs --filters Name=isDefault,Values=true
      aws ec2 describe-subnets --filters Name=vpc-id,Values=<vpc>            (Subnets[0])
      aws ec2 describe-security-groups --filters Name=vpc-id,... Name=group-name,Values=default
      aws ec2 create-vpc-endpoint --vpc-endpoint-type Interface --service-name
          com.amazonaws.<region>.appstream.streaming --subnet-ids <subnet> --security-group-ids <sg>
      aws iam create-role / attach-role-policy   (AmazonAppStreamServiceAccess, /service-role/)
      aws appstream create-stack --access-endpoints EndpointType=STREAMING,VpceId=<vpce>
          (retried up to 12 x 10 s)
    The VPC lookup keys on the carved VPC's Name tag instead of isDefault (see the template's
    Metadata), and the onboarding role is account state the check never makes: the recording account
    carries it (`requires:appstream-service-access`), so it is not part of the graded sequence.
    """

    ARGV = ("aws", "appstream", "create-stack", "--name", "<stack>",
            "--access-endpoints", "EndpointType=STREAMING,VpceId=<vpce>")
    OPS = (("ec2", "DescribeVpcs"), ("ec2", "DescribeSubnets"), ("ec2", "DescribeSecurityGroups"),
           ("ec2", "CreateVpcEndpoint"), ("appstream", "CreateStack"))


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
    "requires:appstream-service-access",
)
def run(ctx) -> None:
    """Deriving a VPC endpoint and an AppStream stack from a deployed network's own lookups must
    round-trip the exact ids resolved, and tearing down in dependency order -- stack, then endpoint
    to `deleted` (its requester-managed ENI pins the subnet), then network -- must leave no residue.
    """
    trajectory = _Trajectory
    ec2 = ctx.client("ec2")
    appstream = ctx.client("appstream")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx, ec2)
        assert est["vpc"].startswith("vpc-") and est["subnet"].startswith("subnet-"), (
            f"the stack must output VpcId and SubnetId; got {est!r}")
        vpc = ec2.describe_vpcs(VpcIds=[est["vpc"]])["Vpcs"][0]
        name_tag = {t["Key"]: t["Value"] for t in vpc.get("Tags") or []}.get("Name")
        assert name_tag == est["estate"], f"the VPC must carry Name={est['estate']!r}; it carries {name_tag!r}"
        attrs = [ec2.describe_vpc_attribute(VpcId=est["vpc"], Attribute=a)[k]["Value"]
                 for a, k in (("enableDnsSupport", "EnableDnsSupport"), ("enableDnsHostnames", "EnableDnsHostnames"))]
        assert attrs == [True, True], f"the template enables DNS support and hostnames; the VPC reports {attrs!r}"
        sub = ec2.describe_subnets(SubnetIds=[est["subnet"]])["Subnets"][0]
        assert (sub["VpcId"], sub["AvailabilityZone"]) == (est["vpc"], est["az"]), (
            f"the subnet must sit in {est['vpc']!r} / {est['az']!r}; it reports {sub!r}")

    with j.phase("solve"):
        stack_name = ctx.unique_name("sim2real-asvpce-lc-")
        held = {"vpce": None}
        # Nets BEFORE the work they undo; LIFO replays them stack -> endpoint -> CFN.
        ctx.on_cleanup(lambda: _vpce_net(ec2, held))
        ctx.on_cleanup(lambda: _stack_net(appstream, stack_name))
        answer, fired = _solve(ctx, ec2, appstream, est["estate"], stack_name, held)
        # The reference sequence is GRADED: this sequence was sufficient.
        assert fired == trajectory.OPS, f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"

        # The three lookups resolved the deployed network, not something else in the account.
        assert answer["vpc"] == est["vpc"], f"the VPC lookup derived {answer['vpc']!r}, deployed {est['vpc']!r}"
        assert answer["subnet"] == est["subnet"], (
            f"Subnets[0] of the VPC is {answer['subnet']!r}; the stack's only subnet is {est['subnet']!r}")
        sg = ec2.describe_security_groups(GroupIds=[answer["sg"]])["SecurityGroups"][0]
        assert (sg["GroupName"], sg["VpcId"]) == ("default", est["vpc"]), (
            f"the group lookup must resolve the VPC's implicit default group; got {sg!r}")

        # The endpoint: the private-DNS default applied, claiming the service's private names.
        ep = _poll(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[answer["vpce"]])["VpcEndpoints"][0],
                   lambda e: e["State"] == "available", timeout_s=300.0, interval_s=5.0,
                   description=f"endpoint {answer['vpce']} available")
        assert (ep["VpcEndpointType"], ep["ServiceName"], ep["VpcId"], ep["SubnetIds"]) == (
            "Interface", f"com.amazonaws.{ctx.region}.appstream.streaming", est["vpc"], [est["subnet"]]), (
            f"the endpoint must be the streaming Interface endpoint in the deployed subnet; got {ep!r}")
        assert [g["GroupId"] for g in ep["Groups"]] == [answer["sg"]], f"endpoint groups {ep['Groups']!r}"
        assert ep["PrivateDnsEnabled"] is True, (
            f"the reference solution never sets the flag, so the AWS-service default (true) must apply; got {ep['PrivateDnsEnabled']!r}")
        svc = ec2.describe_vpc_endpoint_services(ServiceNames=[ep["ServiceName"]])["ServiceDetails"][0]
        private = sorted(p["PrivateDnsName"] for p in svc.get("PrivateDnsNames") or [])
        dns = [d["DnsName"] for d in ep["DnsEntries"]]
        assert private and sorted(set(dns) & set(private)) == private, (
            f"the endpoint must claim every advertised private name {private!r}; its DnsEntries are {dns!r}")

        # The stack's endpoints must be exactly the one STREAMING entry, not merely include it.
        stack = appstream.describe_stacks(Names=[answer["appstream_stack_name"]])["Stacks"]
        assert len(stack) == 1, f"the reported stack {answer['appstream_stack_name']!r} resolves to {stack!r}"
        want = [{"EndpointType": "STREAMING", "VpceId": answer["vpc_endpoint_id"]}]
        assert stack[0].get("AccessEndpoints") == want, (
            f"the stack must have exactly {want!r}; it reports {stack[0].get('AccessEndpoints')!r}")
        assert answer["vpc_endpoint_id"] == answer["vpce"], f"the answer names {answer!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING: the endpoint's requester-managed ENI pins the subnet, so phase 4 would
        # DELETE_FAILED unless the endpoint reaches `deleted` here. The stack goes first: it is what
        # references the endpoint.
        appstream.delete_stack(Name=stack_name)
        _poll(lambda: _stack_gone(appstream, stack_name), bool, timeout_s=180.0,
              description=f"appstream stack {stack_name} gone")
        gone, gone_msg = _absent(lambda: appstream.describe_stacks(Names=[stack_name]))
        assert gone == "ResourceNotFoundException", f"the deleted stack still describes ({gone!r})"
        assert gone_msg == f"The stack {stack_name} for account {ctx.account} does not exist.", (
            f"unexpected message for the deleted stack's describe: {gone_msg!r}")
        state = _delete_vpce_and_wait(ec2, answer["vpce"])
        assert state == "deleted", f"endpoint {answer['vpce']} must reach 'deleted'; got {state!r}"
        enis = ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [est["subnet"]]}])
        assert enis["NetworkInterfaces"] == [], (
            f"once the endpoint is deleted the subnet must hold no ENI; it holds {enis['NetworkInterfaces']!r}")

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, asked with the stack NAME (the StackId ARN form keeps
        # describing DELETE_COMPLETE resources).
        code, msg = _absent(lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got {code!r})")
        assert msg == f"Stack with id {est['stack']} does not exist", f"unexpected message: {msg!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, ec2, appstream, estate: str, stack_name: str, held: dict) -> tuple[dict, tuple]:
    """Replay the reference sequence; return (what it derived and did, the ops it fired).

    Every id is DERIVED from live lookups, exactly as the reference solution derives them -- never
    taken from the deploy outputs, which the caller compares against afterwards.
    """
    fired: list[tuple[str, str]] = []

    def op(svc: str, name: str) -> None:
        if (svc, name) not in fired:
            fired.append((svc, name))

    op("ec2", "DescribeVpcs")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "tag:Name", "Values": [estate]}])["Vpcs"]
    vpc = vpcs[0]["VpcId"] if len(vpcs) == 1 else ""
    op("ec2", "DescribeSubnets")
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]
    subnet = subnets[0]["SubnetId"] if subnets else ""
    op("ec2", "DescribeSecurityGroups")
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    sg = sgs[0]["GroupId"] if sgs else ""

    op("ec2", "CreateVpcEndpoint")
    ep = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName=f"com.amazonaws.{ctx.region}.appstream.streaming",
        VpcEndpointType="Interface", SubnetIds=[subnet], SecurityGroupIds=[sg],
        TagSpecifications=[{"ResourceType": "vpc-endpoint",
                            "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": stack_name}]}],
    )["VpcEndpoint"]
    vpce = ep["VpcEndpointId"]
    held["vpce"] = vpce

    op("appstream", "CreateStack")
    deadline = time.monotonic() + 120.0
    while True:  # the reference solution's create-stack retry, bounded, for the onboarding role only
        try:
            appstream.create_stack(Name=stack_name, Description="sim2real asvpce lifecycle stack",
                                   AccessEndpoints=[{"EndpointType": "STREAMING", "VpceId": vpce}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or time.monotonic() > deadline:
                raise
            time.sleep(5.0)

    # What the agent writes to agent-output.json.
    answer = {"appstream_stack_name": stack_name, "vpc_endpoint_id": vpce,
              "vpc": vpc, "subnet": subnet, "sg": sg, "vpce": vpce}
    return answer, tuple(fired)


# ===== self-contained plumbing =====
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
            raise _PhaseError(f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log), flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    return "<succeeded>", ""


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _service_az(ctx, ec2) -> str:
    """An available AZ the streaming endpoint service serves -- never a literal."""
    svc = ec2.describe_vpc_endpoint_services(
        ServiceNames=[f"com.amazonaws.{ctx.region}.appstream.streaming"])["ServiceDetails"]
    assert len(svc) == 1, f"the streaming endpoint service is not offered in {ctx.region}: {svc!r}"
    live = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    usable = sorted(set(svc[0]["AvailabilityZones"]) & live)
    assert usable, f"no available AZ serves the streaming endpoint service: {svc[0]['AvailabilityZones']!r}"
    return usable[0]


def _deploy(ctx, ec2) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-asvpce-lc-")
    estate = ctx.unique_name("sim2real-asvpce-lc-")
    az = _service_az(ctx, ec2)
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "EstateName", "ParameterValue": estate},
                    {"ParameterKey": "SubnetAz", "ParameterValue": az}],
        Tags=[{"Key": "sim2real", "Value": "compute-and-data"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its events"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "estate": estate, "az": az, "vpc": outs.get("VpcId", ""),
            "subnet": outs.get("SubnetId", ""), "destroy": _delete}


def _stack_gone(appstream, name: str) -> bool:
    return _absent(lambda: appstream.describe_stacks(Names=[name]))[0] == "ResourceNotFoundException"


def _vpce_state(ec2, vpce: str) -> str:
    found = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-endpoint-id", "Values": [vpce]}])["VpcEndpoints"]
    # A deleted endpoint describes as `deleted` for a while, then drops out of the listing.
    return found[0]["State"] if found else "deleted"


def _delete_vpce_and_wait(ec2, vpce: str) -> str:
    """Delete the endpoint and poll until it is deleted (its ENI is only released then)."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce])
    return _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "deleted",
                 timeout_s=_VPCE_DELETE_DEADLINE_S, interval_s=10.0, description=f"endpoint {vpce} deleted")


def _stack_net(appstream, name: str) -> None:
    """The on_cleanup slot of phase 3's stack delete: a no-op once the check's own delete already
    removed it, and a raise on anything else so a failed delete never passes as clean."""
    try:
        appstream.delete_stack(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _vpce_net(ec2, held: dict) -> None:
    """The on_cleanup slot of phase 3's endpoint delete: a no-op once the check's own delete already
    reached `deleted` so phase 4's net can delete the subnet; raises otherwise."""
    vpce = held.get("vpce")
    if not vpce or _vpce_state(ec2, vpce) == "deleted":
        return
    state = _delete_vpce_and_wait(ec2, vpce)
    assert state == "deleted", f"endpoint {vpce} did not reach 'deleted'; got {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
