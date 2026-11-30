"""ec2mr-pip-e2e-multi-eni-inventory-lifecycle."""

from __future__ import annotations

import contextlib
import ipaddress
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-pip-e2e-multi-eni-inventory-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation is only the deploy/destroy front end here, not what is under test.
SERVICES = ["ec2"]

#: No setup/pre_invoke/post_invoke phases: the estate is built by deploy and the task is read-only.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ec2mr_pip_multi_eni_estate" / "template.json"

#: A stack carrying an EC2 instance takes minutes to create and minutes to delete.
_STACK_DEADLINE_S = 600.0


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation-built instance plus an out-of-band second ENI enumerates to 3 private IPs;
    removing the ENI restores one interface, and the stack then deletes to DELETE_COMPLETE.
    """
    trajectory = _Ec2mrPipTrajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first so it runs last, even after a timeout

    tok = ctx.unique_name("sim2real-ec2mr-pip-e2e-")
    ec2 = ctx.client("ec2")
    state: dict = {"eni": None}

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok)
        assert est["instance"], f"the stack produced no InstanceId output: {est!r}"
        assert est["subnet"], f"the stack produced no SubnetId output: {est!r}"

        inst = _poll(lambda: _one(ec2, est["instance"]),
                     lambda i: i["State"]["Name"] == "running",
                     timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                     description=f"instance {est['instance']} reaches running")
        assert inst["VpcId"] == est["vpc"], (
            f"the deployed instance reports VPC {inst.get('VpcId')!r}, but the stack output says "
            f"{est['vpc']!r}"
        )
        assert inst["PrivateIpAddress"] == est["private_ip"], (
            f"the stack's PrivateIp output is {est['private_ip']!r} but DescribeInstances reports "
            f"{inst.get('PrivateIpAddress')!r} — the IaC front end and the data service disagree"
        )

        # An interface the template does not own; the subnet cannot be deleted while it lives.
        eni = ec2.create_network_interface(
            SubnetId=est["subnet"], Groups=[est["sg"]],
            Description=f"{tok} out-of-band second interface",
            SecondaryPrivateIpAddressCount=1,
            TagSpecifications=[{"ResourceType": "network-interface",
                                "Tags": [{"Key": "Name", "Value": tok}]}])["NetworkInterface"]
        state["eni"] = eni["NetworkInterfaceId"]
        ctx.on_cleanup(lambda: _release_eni_net(ec2, state))
        assert len(eni["PrivateIpAddresses"]) == 2, (
            f"the out-of-band interface was asked for one secondary address, so it holds 2; it holds "
            f"{[a['PrivateIpAddress'] for a in eni['PrivateIpAddresses']]!r}"
        )
        ec2.attach_network_interface(
            NetworkInterfaceId=state["eni"], InstanceId=est["instance"], DeviceIndex=1)
        two = _poll(lambda: _one(ec2, est["instance"]),
                    lambda i: len(i["NetworkInterfaces"]) == 2, timeout_s=240.0,
                    description=f"{est['instance']} reports both interfaces")
        assert len(two["NetworkInterfaces"]) == 2, (
            f"the estate is a two-interface instance; it reports "
            f"{[n['NetworkInterfaceId'] for n in two['NetworkInterfaces']]!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est, trajectory)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert len(answer["ips"]) == 3, (
            f"the estate holds one single-address interface and one two-address interface, so the "
            f"answer has 3 private IPs; the trajectory derived {answer['ips']!r}"
        )
        assert est["private_ip"] in answer["ips"], (
            f"the stack's own PrivateIp output {est['private_ip']!r} must appear in the derived "
            f"answer {answer['ips']!r}"
        )
        assert answer["scalar"] == est["private_ip"], (
            f"the scalar PrivateIpAddress field should be the stack's PrivateIp output "
            f"{est['private_ip']!r}; it read {answer['scalar']!r}"
        )
        assert len(answer["ips"]) > 1, (
            f"the whole point of the added DescribeNetworkInterfaces step: the answer must hold more "
            f"addresses than the scalar field's one, and it holds {answer['ips']!r}"
        )
        net = ipaddress.ip_network("10.81.1.0/28")
        outside = [ip for ip in answer["ips"] if ipaddress.ip_address(ip) not in net]
        assert outside == [], (
            f"every derived address comes from the template's subnet CIDR 10.81.1.0/28; {outside!r} "
            f"do not"
        )
        assert answer["region"] == ctx.region, (
            f"the answer is attributed to region {answer['region']!r}, expected {ctx.region!r}"
        )

    with j.phase("cleanup"):
        # DeleteStack cannot remove the interface, and the subnet delete fails DependencyViolation
        # while it lives. Graded here because a cleanup-time failure cannot fail the check.
        assert _release_eni(ec2, state) == 0, (
            f"cleanup did not detach and delete the out-of-band interface {state['eni']!r}"
        )
        code = _absent_code(lambda: ec2.describe_network_interfaces(
            NetworkInterfaceIds=[state["eni"]]))
        assert code == "InvalidNetworkInterfaceID.NotFound", (
            f"interface {state['eni']!r} still resolves after cleanup (got {code!r}) — the removal is "
            f"not observable"
        )
        back = _one(ec2, est["instance"])
        assert len(back["NetworkInterfaces"]) == 1, (
            f"with the out-of-band interface gone the instance is back to one interface; it reports "
            f"{[n['NetworkInterfaceId'] for n in back['NetworkInterfaces']]!r}"
        )
        assert _every_private_ip(back) == [est["private_ip"]], (
            f"the instance's address set should be back to the stack's own "
            f"{[est['private_ip']]!r}; it is {_every_private_ip(back)!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, (
            "stack deletion did not reach DELETE_COMPLETE — if it reports DELETE_FAILED on the "
            "subnet, cleanup left an interface behind"
        )
        # Absence is asserted through CloudFormation: a terminated instance stays describable in EC2
        # for minutes.
        err = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert err == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}: "
            f"expected {want!r}, got {err!r} — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# The solve calls are frozen as SDK operation names; the answer is derived at run time from the
# bytes read, never frozen.
class _Ec2mrPipTrajectory:
    #: The operation sequence the solve phase must fire, in order. DescribeNetworkInterfaces is
    #: needed because an instance's scalar PrivateIpAddress is only one of its addresses.
    OPS = ("DescribeRegions", "DescribeInstances", "DescribeNetworkInterfaces")

    #: The instance states counted as present.
    STATE_FILTER = ("pending", "running", "stopping", "stopped")

    #: The equivalent CLI command, for reference only; never executed.
    UPSTREAM_ARGV = (
        "aws", "ec2", "describe-instances", "--region", "$region",
        "--filters", "Name=instance-state-name,Values=pending,running,stopping,stopped",
        "--query", "Reservations[].Instances[].[InstanceId,PrivateIpAddress]",
        "--output", "text",
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, keeping AssertionError an AssertionError
    and preserving a non-assertion's original text."""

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
        """Print the per-phase verdicts; called from on_cleanup so it survives a timeout."""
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


_SUCCEEDED = "<succeeded>"


def _absent_error(fn) -> tuple:
    """(code, message) of the error fn() raises; a success fails the check (the stack is gone)."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises, or _SUCCEEDED when it succeeds; for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _one(ec2, iid: str) -> dict:
    res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    flat = [i for r in res for i in r["Instances"]]
    assert len(flat) == 1, (
        f"DescribeInstances(InstanceIds=[{iid!r}]) must describe exactly one instance; it returned "
        f"{len(flat)} across {len(res)} reservation(s)"
    )
    return flat[0]


def _every_private_ip(instance: dict) -> list[str]:
    return sorted({a["PrivateIpAddress"] for nic in instance["NetworkInterfaces"]
                   for a in nic["PrivateIpAddresses"]})


def _usable_azs(ec2, want: str = "t3.micro") -> list[str]:
    """The available AZs that offer `want`; not every AZ offers t3.micro (e.g. us-east-1e)."""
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
    """Create the stack (its delete registered before the create) and return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-ec2mr-pip-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Call DeleteStack and poll to a terminal state; 0 when it is gone.

        Issues the API call every time it is invoked, uncached: DeleteStack is documented
        idempotent, so a repeat call against an already-deleted stack must itself answer success,
        not a remembered Python value.
        """
        cfn.delete_stack(StackName=stack)
        try:
            status = _poll(lambda: _stack_status(ctx, stack),
                            lambda s: s in ("GONE", "DELETE_FAILED"),
                            timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                            description=f"stack {stack} reaches a terminal delete state")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if status == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    az = _usable_azs(ec2)[0]
    ami = _al2023_ami(ec2)
    ctx.on_cleanup(_delete_net)  # before the create, so a mid-create kill does not strand it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "AvailabilityZone", "ParameterValue": az},
                    {"ParameterKey": "ImageId", "ParameterValue": ami},
                    {"ParameterKey": "NameTag", "ParameterValue": tok}],
    )
    # Any terminal state ends the poll, so a rollback reports its status instead of timing out.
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
    return {"stack": stack, "vpc": outs.get("VpcId", ""), "subnet": outs.get("SubnetId", ""),
            "sg": outs.get("SecurityGroupId", ""), "instance": outs.get("InstanceId", ""),
            "private_ip": outs.get("InstancePrivateIp", ""), "destroy": _delete}


def _solve(ctx, est: dict, trajectory) -> tuple[dict, tuple[str, ...]]:
    """Run the frozen operation sequence over the deployed estate, recording each op as it fires."""
    ec2 = ctx.client("ec2")
    fired: list[str] = []

    fired.append("DescribeRegions")
    enabled = {r["RegionName"] for r in ec2.describe_regions()["Regions"]}
    assert ctx.region in enabled, (
        f"the target region {ctx.region!r} is not in the enabled set {sorted(enabled)!r}"
    )

    fired.append("DescribeInstances")
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "vpc-id", "Values": [est["vpc"]]},
                     {"Name": "instance-state-name", "Values": list(trajectory.STATE_FILTER)}]):
        for res in page["Reservations"]:
            found.extend(res["Instances"])
    assert len(found) == 1, (
        f"the estate holds exactly one instance; the state-filtered enumeration of {est['vpc']} "
        f"returned {[i['InstanceId'] for i in found]!r}"
    )
    inst = found[0]

    fired.append("DescribeNetworkInterfaces")
    enis = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "attachment.instance-id", "Values": [inst["InstanceId"]]}]):
        enis.extend(page["NetworkInterfaces"])
    assert len(enis) == 2, (
        f"the estate's instance carries two interfaces; the interface enumeration returned "
        f"{[e['NetworkInterfaceId'] for e in enis]!r}"
    )
    ips = sorted({a["PrivateIpAddress"] for e in enis for a in e["PrivateIpAddresses"]})
    return ({"region": ctx.region, "instance": inst["InstanceId"],
             "scalar": inst.get("PrivateIpAddress"), "ips": ips}, tuple(fired))


def _release_eni(ec2, state: dict) -> int:
    """Detach the out-of-band interface, wait for `available`, delete it; 0 on success.
    The result is cached so the cleanup net is a no-op after the graded call."""
    nic = state.get("eni")
    if nic is None or state.get("released") is not None:
        return 0 if nic is None else state["released"]
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        code = _absent_code(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[nic]))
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
            # DeleteNetworkInterface can still answer "currently in use" just after the interface
            # reads `available`, so the delete is retried inside this bounded loop.
            code = _absent_code(lambda: ec2.delete_network_interface(NetworkInterfaceId=nic))
            if code == _SUCCEEDED:
                state["released"] = 0
                return 0
        time.sleep(5)
    state["released"] = 1
    return 1


def _release_eni_net(ec2, state: dict) -> None:
    """Cleanup net for the interface; a failure other than not-found raises."""
    try:
        rc = _release_eni(ec2, state)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("InvalidAttachmentID.NotFound", "InvalidNetworkInterfaceID.NotFound")
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"interface {state.get('eni')!r} release raised "
                               f"{type(exc).__name__}: {exc}") from exc
        return
    if rc != 0:
        raise RuntimeError(f"interface {state.get('eni')!r} was not detached and deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
