"""e2e-asghc-asg-instance-health-check-failure-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-asghc-asg-instance-health-check-failure-lifecycle"

#: Deploys real CloudFormation infrastructure end to end through destroy.
GROUP = "deploy-e2e-lifecycle"

#: The services this check's claim is about. cloudformation is infrastructure of the replay
#: (deploy/destroy), not the subject.
SERVICES = ["autoscaling", "ec2", "elbv2"]

#: Six phases. No `setup` phase: the deployed stack seeds nothing that needs preparing before
#: pre_invoke scales the group up.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "asghc-elbv2-stack" / "template.json"

#: VPC + SG + IAM instance profile + launch template + internal NLB + ASG: the NLB dominates
#: (measured ~2 min to active outside CFN); sized for a throttled pool.
_STACK_DEADLINE_S = 900
#: pre_invoke/post_invoke budget: measured time for a t3.micro to reach InService or terminate.
_SCALE_DEADLINE_S = 480
#: Residual instance ENIs release within a minute of termination.
_RESIDUE_DEADLINE_S = 300

_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


class _Trajectory:
    """The exact SDK call sequence this check's diagnosis must reproduce, in first-issue order.

    Five distinct operations, each issued once. UPSTREAM_ARGV documents the equivalent CLI
    invocations only; nobody executes them. The derivation (which port, which SG, whether any rule
    admits it) stays live in _solve and is asserted in run() against the deployed stack's outputs.
    """

    OPS = (
        ("autoscaling", "DescribeAutoScalingGroups"),
        ("ec2", "DescribeLaunchTemplateVersions"),
        ("elbv2", "DescribeTargetGroups"),
        ("elbv2", "DescribeLoadBalancers"),
        ("ec2", "DescribeSecurityGroups"),
    )

    UPSTREAM_ARGV = (
        "aws autoscaling describe-auto-scaling-groups --query AutoScalingGroups[0].[HealthCheckType,"
        "HealthCheckGracePeriod,LaunchTemplate.LaunchTemplateId]",
        "aws autoscaling describe-auto-scaling-groups --query AutoScalingGroups[0].TargetGroupARNs[0]",
        "aws ec2 describe-launch-template-versions --versions $Latest --query ...SecurityGroupIds[0]",
        "aws elbv2 describe-target-groups --query TargetGroups[0].[TargetGroupName,HealthCheckProtocol,"
        "HealthCheckPort,HealthCheckPath]",
        "aws elbv2 describe-target-groups --query TargetGroups[0].LoadBalancerArns[0]",
        "aws elbv2 describe-load-balancers --query LoadBalancers[0].[Type,Scheme]",
        "aws ec2 describe-security-groups --query SecurityGroups[0].IpPermissions[].[IpProtocol,"
        "FromPort,ToPort]",
        "aws ec2 describe-security-groups --query ...IpPermissions[].UserIdGroupPairs[].GroupId",
    )

    #: The ingress summary, rendered as (protocol, port-or-range) strings.
    INGRESS_SUMMARY = ("TCP 1018-1023", "TCP 988", "all traffic")


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control", "cap:c4")
def run(ctx) -> None:
    """The frozen diagnosis trajectory derives the deployed stack's root cause; pre_invoke
    converges twice to the one instance the target group then lists, post_invoke empties both
    the group's and EC2's view with no ENI left, and destroy releases what deploy took.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer at all on this target, and this lifecycle's deploy and "
        "destroy phases are CloudFormation; the missing tool is cloudformation")
    trajectory = _Trajectory
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        g = _group(ctx, out["ASGName"])
        assert (g["MinSize"], g["MaxSize"], g["DesiredCapacity"], g["HealthCheckType"],
                g["HealthCheckGracePeriod"]) == (0, 2, 0, "ELB", 200), f"deployed group: {g!r}"
        assert g["TargetGroupARNs"] == [out["TargetGroupArn"]], (
            f"the group is not attached to the stack's target group: {g['TargetGroupARNs']!r}")
        assert g["Instances"] == [], f"the baseline must hold no instance: {g['Instances']!r}"
        lb = elb.describe_load_balancers(LoadBalancerArns=[out["NLBArn"]])["LoadBalancers"][0]
        assert lb["State"]["Code"] == "active", f"CREATE_COMPLETE with the NLB {lb['State']!r}"

    with j.phase("pre_invoke"):
        # Scale up: grow max if needed, Min=Desired=1, wait for >=1 Pending/InService. Run TWICE:
        # a retry reruns it, and a second run must converge to the SAME instance
        # rather than launch another.
        first = _pre_invoke(ctx, out["ASGName"])
        second = _pre_invoke(ctx, out["ASGName"])
        assert len(first) == 1, f"pre_invoke produced {first!r}, expected one live instance"
        assert second == first, f"pre_invoke is not idempotent: {first!r} then {second!r}"
        assert _group(ctx, out["ASGName"])["DesiredCapacity"] == 1, "desired is not 1"

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["ASGName"])
        # This exact sequence is graded: it was sufficient, and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the diagnosis fired {fired!r}, the graded sequence is {trajectory.OPS!r}")
        want = {"sg": out["SecurityGroupId"], "tg_name": out["TargetGroupName"],
                "hc": ("HTTP", "4000", "/health-check"), "lb": out["NLBArn"],
                "lb_kind": ("network", "internal"), "hc_type": ("ELB", 200),
                "ingress": trajectory.INGRESS_SUMMARY, "sources": (out["SecurityGroupId"],),
                "admits": ()}
        assert answer == want, f"the diagnosis derived {answer!r}, the deployed stack is {want!r}"
        # The instance pre_invoke launched is the one the NLB is checking.
        # Registration follows InService, so poll the target group to list ANY target, then
        # assert it is exactly the instance the group launched.
        listed = _poll(lambda: _target_health(ctx, out["TargetGroupArn"]), bool,
                       timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
                       description="the target group lists the pre_invoke instance")
        assert sorted(listed) == first, (
            f"the target group lists {sorted(listed)!r}, the group launched {first!r}")
        # The diagnosis found no rule admitting the NLB's health check (answer["admits"] == ()),
        # so the registered target can never pass it: a target the health check has already
        # marked healthy would contradict the diagnosis.
        states = {k: v[0] for k, v in listed.items()}
        assert "healthy" not in states.values(), (
            f"the diagnosed SG admits no health-check traffic, so no target should read healthy: "
            f"{states!r}")

    with j.phase("post_invoke"):
        # Scale in: Min=Desired=0, then wait until BOTH views are empty — ASG.Instances clears on
        # terminate while EC2 keeps the instance in shutting-down for 30-60 s.
        views = _post_invoke(ctx, out["ASGName"])
        assert views == ([], []), f"post_invoke did not restore the baseline: {views!r}"
        assert _post_invoke(ctx, out["ASGName"]) == ([], []), "a second post_invoke must be a no-op"
        g = _group(ctx, out["ASGName"])
        assert (g["MinSize"], g["DesiredCapacity"]) == (0, 0), f"restored bounds: {g!r}"

    with j.phase("cleanup"):
        # COSMETIC for destroy (CloudFormation would terminate a straggler itself), graded because
        # it proves the restore left no instance ENI behind: the stack's subnet holds exactly the
        # NLB's interface, with no instance ENI lingering past termination.
        enis = _poll(lambda: _subnet_enis(ctx, out["SubnetId"]),
                     lambda e: all(t == "network_load_balancer" for _, t in e),
                     timeout_s=_RESIDUE_DEADLINE_S, interval_s=10.0,
                     description="only the NLB's ENI remains in the subnet")
        assert [t for _, t in enis] == ["network_load_balancer"], (
            f"the subnet should hold exactly the NLB's one ENI: {enis!r}")

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        expected = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == expected, (
            f"CloudFormation must refuse to describe resources of the deleted stack "
            f"{est['stack']!r} with {expected!r}; got {got!r}")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        left = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[out["ASGName"]])[
            "AutoScalingGroups"]
        assert left == [], f"the stack's group survived its stack: {left!r}"
        got = _absent_error(lambda: ec2.describe_launch_templates(
            LaunchTemplateIds=[out["LaunchTemplateId"]]))
        expected = ("InvalidLaunchTemplateId.NotFound",
                    "At least one of the launch templates specified in the request does not "
                    "exist.")
        assert got == expected, (
            f"the stack's launch template survived its stack: expected {expected!r}, got {got!r}")


def _pre_invoke(ctx, name: str) -> list[str]:
    asg = ctx.client("autoscaling")
    g = _group(ctx, name)
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=1,
                                  MaxSize=max(g.get("MaxSize", 0), 1), DesiredCapacity=1)
    g = _poll(lambda: _group(ctx, name),
              lambda g: len([i for i in g["Instances"]
                             if i["LifecycleState"] in ("Pending", "InService")]) >= 1,
              timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
              description=f"{name} has a live instance")
    return sorted(i["InstanceId"] for i in g["Instances"]
                  if i["LifecycleState"] in ("Pending", "InService"))


def _post_invoke(ctx, name: str) -> tuple[list, list[str]]:
    ctx.client("autoscaling").update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0,
                                                        DesiredCapacity=0)
    return _poll(lambda: (_group(ctx, name)["Instances"], _live_instances(ctx, name)),
                 lambda r: not r[0] and not r[1], timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
                 description=f"{name} terminated in both views")


def _solve(ctx, name: str) -> tuple[dict, tuple]:
    """Replay the exact call sequence; return (the derived diagnosis, the ops fired)."""
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    fired: list[tuple[str, str]] = []

    def op(service: str, opname: str) -> None:
        if (service, opname) not in fired:
            fired.append((service, opname))

    op("autoscaling", "DescribeAutoScalingGroups")
    g = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    op("ec2", "DescribeLaunchTemplateVersions")
    ver = ec2.describe_launch_template_versions(
        LaunchTemplateId=g["LaunchTemplate"]["LaunchTemplateId"],
        Versions=["$Latest"])["LaunchTemplateVersions"][0]
    sg = ver["LaunchTemplateData"]["SecurityGroupIds"][0]
    op("elbv2", "DescribeTargetGroups")
    tg = elb.describe_target_groups(TargetGroupArns=[g["TargetGroupARNs"][0]])["TargetGroups"][0]
    op("elbv2", "DescribeLoadBalancers")
    lb = elb.describe_load_balancers(LoadBalancerArns=[tg["LoadBalancerArns"][0]])[
        "LoadBalancers"][0]
    op("ec2", "DescribeSecurityGroups")
    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    summary = sorted(
        "all traffic" if p["IpProtocol"] == "-1" else
        f"{p['IpProtocol'].upper()} {p['FromPort']}" if p["FromPort"] == p["ToPort"] else
        f"{p['IpProtocol'].upper()} {p['FromPort']}-{p['ToPort']}" for p in perms)
    sources = sorted({x["GroupId"] for p in perms for x in p["UserIdGroupPairs"]})
    port = int(tg["HealthCheckPort"])
    answer = {"sg": sg, "tg_name": tg["TargetGroupName"],
              "hc": (tg["HealthCheckProtocol"], tg["HealthCheckPort"], tg["HealthCheckPath"]),
              "lb": lb["LoadBalancerArn"], "lb_kind": (lb["Type"], lb["Scheme"]),
              "hc_type": (g["HealthCheckType"], g["HealthCheckGracePeriod"]),
              "ingress": tuple(summary), "sources": tuple(sources),
              "admits": tuple(r["CidrIp"] for p in _admits(perms, port)
                              for r in p.get("IpRanges", []))}
    return answer, tuple(fired)


def _subnet_enis(ctx, subnet: str) -> list[tuple[str, str]]:
    rows = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])["NetworkInterfaces"]
    return sorted((r["NetworkInterfaceId"], r.get("InterfaceType", "")) for r in rows)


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
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _cloudformation_unavailable(ctx) -> bool:
    """True only when the target does not answer CloudFormation at all."""
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create; return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-asghc-e2e-")
    tok = ctx.unique_name("sim2real-asghc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so a second call stays a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _teardown() -> None:
        """A failed delete raises (RF-H3): only a stack that reaches DELETE_COMPLETE is clean."""
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_teardown)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in {
            "AvailabilityZone": _usable_az(ctx), "S3PrefixListId": _s3_prefix_list(ctx),
            "ImageId": _AL2023_PARAM, "LaunchTemplateName": tok, "TargetGroupName": tok,
            "LoadBalancerName": tok, "AutoScalingGroupName": tok}.items()],
        Tags=[{"Key": "sim2real", "Value": "asghc"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outs.get("ASGName") == tok and outs.get("TargetGroupName") == tok, (
        f"the stack's outputs do not carry the run's names: {outs!r}")
    return {"stack": stack, "outputs": outs, "destroy": _delete}


# ===== self-contained helpers =====
def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type — both halves are load-bearing."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _s3_prefix_list(ctx) -> str:
    """The region's S3 managed prefix list — looked up, never a literal (the id is per region)."""
    pls = ctx.client("ec2").describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    assert len(pls) == 1, f"expected one S3 managed prefix list, got {pls!r}"
    return pls[0]["PrefixListId"]


def _live_instances(ctx, asg_name: str) -> list[str]:
    """Instance ids EC2 reports in a non-terminated state under the group's launch tag."""
    out: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [asg_name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}]):
        out.extend(i["InstanceId"] for r in page["Reservations"] for i in r["Instances"])
    return sorted(out)


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


def _target_health(ctx, tg: str) -> dict:
    """{instance id: (state, reason)} for every target the group reports."""
    return {d["Target"]["Id"]: (d["TargetHealth"]["State"], d["TargetHealth"].get("Reason"))
            for d in ctx.client("elbv2").describe_target_health(
                TargetGroupArn=tg)["TargetHealthDescriptions"]}


def _admits(perms: list[dict], port: int) -> list[dict]:
    """The ingress permissions that admit TCP `port` from an ADDRESS source (an IPv4/IPv6 range or
    a prefix list). A self-referencing group pair cannot admit an NLB's health-check traffic,
    which comes from the NLB's private address, not from a member of the group."""
    hits = []
    for p in perms:
        proto = p.get("IpProtocol")
        covers = proto == "-1" or (proto == "tcp" and p.get("FromPort", -1) <= port
                                   <= p.get("ToPort", -1))
        if covers and (p.get("IpRanges") or p.get("Ipv6Ranges") or p.get("PrefixListIds")):
            hits.append(p)
    return hits


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
