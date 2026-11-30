"""e2e-asgdx-diagnose-asg-instance-issues-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-asgdx-diagnose-asg-instance-issues-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint); the leading `deploy` makes the check lint require deployments/.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is the deploy/destroy front-end of the replay.
SERVICES = ["autoscaling", "ec2", "elbv2"]

#: The phases this task HAS, as a literal, each entered through `with j.phase(...)`.
#: No `setup`: the stack has no BucketDeployment -- it deploys the group at
#: DesiredCapacity=0 and seeds nothing.
PHASES = ("deploy", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

#: NLB provisioning dominates both stack transitions; declared so the suite budget follows.
_STACK_DEADLINE_S = 900
_SCALE_DEADLINE_S = 480

TEMPLATE = Path(__file__).parent / "deployments" / "asgdx-fault-estate" / "template.json"

#: The declared estate, as the template states it -- what the diagnosis must recover.
SUBNET_CIDR = "172.25.0.0/23"
WANT_HC = {"HealthCheckProtocol": "HTTP", "HealthCheckPort": "4000", "HealthCheckPath": "/sync-health-check",
           "Port": 44300, "UnhealthyThresholdCount": 10}
DESIRED = 2


class _Trajectory:
    """The FROZEN solve sequence, as SDK operations in issue order.

    ARGV is the equivalent AWS CLI invocations, provenance only; nobody executes it. Several CLI
    calls differ only in their projection, so the SDK walk collapses them to one call per hop.
    """

    OPS = (
        ("autoscaling", "DescribeAutoScalingGroups"),
        ("ec2", "DescribeLaunchTemplateVersions"),
        ("ec2", "DescribeSecurityGroups"),
        ("elbv2", "DescribeTargetGroups"),
        ("elbv2", "DescribeLoadBalancers"),
        ("ec2", "DescribeSubnets"),
    )
    ARGV = (
        "aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names $ASG --query "
        "AutoScalingGroups[0].{HealthCheckGracePeriod,HealthCheckType,LaunchTemplate.LaunchTemplateId,TargetGroupARNs[0]}",
        "aws ec2 describe-launch-template-versions --launch-template-id $LT --versions $Latest --query "
        "LaunchTemplateVersions[0].LaunchTemplateData.SecurityGroupIds[0]",
        "aws ec2 describe-security-groups --group-ids $SG --query SecurityGroups[0].IpPermissions",
        "aws elbv2 describe-target-groups --target-group-arns $TG --query TargetGroups[0].{HealthCheck*,Port,LoadBalancerArns[0]}",
        "aws elbv2 describe-load-balancers --load-balancer-arns $NLB --query LoadBalancers[0].{Scheme,AvailabilityZones[0].SubnetId}",
        "aws ec2 describe-subnets --subnet-ids $SUBNET --query Subnets[0].CidrBlock",
    )


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Diagnoses an ELB-health-checked ASG whose instances fail because their security group
    admits no inbound traffic: deploy from a real CloudFormation stack, reset twice, walk the
    frozen diagnosis, restore to zero in both Auto Scaling and EC2, release ENIs, destroy."""
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        missing = sorted(k for k in ("AutoScalingGroupName", "HelperSecurityGroupId", "HelperSubnetId",
                                     "LaunchTemplateId", "TargetGroupArn", "NetworkLoadBalancerArn")
                         if not est["out"].get(k))
        assert missing == [], f"the stack produced no {missing!r} output: {est['out']!r}"
        name = est["out"]["AutoScalingGroupName"]
        g = _group(ctx, name)
        base = (g["MinSize"], g["MaxSize"], g["DesiredCapacity"], len(g["Instances"]))
        assert base == (0, 2, 0, 0), f"the deployed baseline is (min, max, desired, instances) {base!r}, expected (0, 2, 0, 0)"

    with j.phase("pre_invoke"):
        # The reset: Min=Desired=2, Max raised to at least 2, then wait for two live
        # instances. Run it TWICE: a failed reset is rerun, so it must converge.
        first = _scale_up(ctx, name)
        second = _scale_up(ctx, name)
        assert first == second == (DESIRED, DESIRED, DESIRED), (
            f"the reset is not idempotent: first {first!r}, second {second!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, name)
        # The frozen sequence is graded, not decorative.
        assert fired == _Trajectory.OPS, f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        want = {
            "health_check_type": "ELB", "grace": 0,
            "sg": est["out"]["HelperSecurityGroupId"], "inbound": [],
            "hc": WANT_HC, "nlb": est["out"]["NetworkLoadBalancerArn"], "scheme": "internal",
            "subnet": est["out"]["HelperSubnetId"], "cidr": SUBNET_CIDR,
        }
        assert answer == want, f"the diagnosis derived {answer!r}, the deployed fault is {want!r}"
        assert answer["hc"]["HealthCheckPort"] != str(answer["hc"]["Port"]), (
            "the derived fix port equals the traffic port; the fix must open the health-check port"
        )

    with j.phase("post_invoke"):
        # The restore: Min=Desired=0, then wait until BOTH views are empty -- the group's
        # Instances and EC2's non-terminated instances carrying the group's tag.
        asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0)

        def _views() -> dict:
            live = ec2.describe_instances(Filters=[
                {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
                {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
            ])["Reservations"]
            return {"asg": [i["InstanceId"] for i in _group(ctx, name)["Instances"]],
                    "ec2": sorted(i["InstanceId"] for r in live for i in r["Instances"])}

        views = _poll(_views, lambda v: v == {"asg": [], "ec2": []}, timeout_s=_SCALE_DEADLINE_S,
                      interval_s=10.0, description=f"{name} restored to zero instances in both views")
        assert views == {"asg": [], "ec2": []}, f"the restore left {views!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING: the stack deletes the security group after the group, and a terminated
        # instance's ENI can outlive the instance. Asserting the SG holds no ENI here is what
        # makes phase 6 a clean delete rather than a DependencyViolation retry inside CFN.
        sg = est["out"]["HelperSecurityGroupId"]
        enis = _poll(lambda: [n["NetworkInterfaceId"] for n in ec2.describe_network_interfaces(
                         Filters=[{"Name": "group-id", "Values": [sg]}])["NetworkInterfaces"]],
                     lambda e: e == [], timeout_s=300.0, interval_s=10.0,
                     description=f"every ENI released from {sg}")
        assert enis == [], f"ENIs still attached to {sg}: {enis!r}"
        th = elbv2.describe_target_health(TargetGroupArn=est["out"]["TargetGroupArn"])["TargetHealthDescriptions"]
        assert th == [], f"the target group still lists targets after the restore: {th!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert got == want, f"CloudFormation answered {got!r} for the deleted stack {est['stack']!r}, expected {want!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, name: str) -> tuple[dict, tuple]:
    """Replay the frozen walk; return (the derived diagnosis, the ops fired). The DERIVATION stays
    live: every hop's identifier comes from the previous hop's response, never from the outputs."""
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    fired: list[tuple[str, str]] = []

    def op(service: str, operation: str) -> None:
        fired.append((service, operation))

    op("autoscaling", "DescribeAutoScalingGroups")
    g = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    op("ec2", "DescribeLaunchTemplateVersions")
    ver = ec2.describe_launch_template_versions(LaunchTemplateId=g["LaunchTemplate"]["LaunchTemplateId"],
                                                Versions=["$Latest"])["LaunchTemplateVersions"][0]
    sg = ver["LaunchTemplateData"]["SecurityGroupIds"][0]
    op("ec2", "DescribeSecurityGroups")
    inbound = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    op("elbv2", "DescribeTargetGroups")
    tg = elbv2.describe_target_groups(TargetGroupArns=[g["TargetGroupARNs"][0]])["TargetGroups"][0]
    op("elbv2", "DescribeLoadBalancers")
    lb = elbv2.describe_load_balancers(LoadBalancerArns=[tg["LoadBalancerArns"][0]])["LoadBalancers"][0]
    subnet = lb["AvailabilityZones"][0]["SubnetId"]
    op("ec2", "DescribeSubnets")
    cidr = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]["CidrBlock"]
    answer = {
        "health_check_type": g["HealthCheckType"], "grace": g.get("HealthCheckGracePeriod"),
        "sg": sg, "inbound": inbound, "hc": {k: tg.get(k) for k in WANT_HC},
        "nlb": lb["LoadBalancerArn"], "scheme": lb["Scheme"], "subnet": subnet, "cidr": cidr,
    }
    return answer, tuple(fired)


def _scale_up(ctx, name: str) -> tuple:
    asg = ctx.client("autoscaling")
    g = _group(ctx, name)
    asg.update_auto_scaling_group(AutoScalingGroupName=name, MinSize=DESIRED,
                                  MaxSize=max(g.get("MaxSize", 0), DESIRED), DesiredCapacity=DESIRED)
    _poll(lambda: [i for i in _group(ctx, name)["Instances"] if i["LifecycleState"] in ("Pending", "InService")],
          lambda live: len(live) >= DESIRED, timeout_s=_SCALE_DEADLINE_S, interval_s=10.0,
          description=f"{name} reached {DESIRED} live instances")
    g = _group(ctx, name)
    return (g["MinSize"], g["MaxSize"], g["DesiredCapacity"])


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The phase rides in the
    exception MESSAGE; an AssertionError stays an AssertionError, anything else keeps its text."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-asgdx-e2e-")
    offers = ctx.client("ec2").describe_instance_type_offerings(
        LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
    )["InstanceTypeOfferings"]
    azs = sorted(o["Location"] for o in offers)
    assert azs, f"no AZ in {ctx.region!r} offers t3.micro"
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=10.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "Token", "ParameterValue": stack},
                    {"ParameterKey": "AvailabilityZone", "ParameterValue": azs[0]}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=10.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "out": outs, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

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
