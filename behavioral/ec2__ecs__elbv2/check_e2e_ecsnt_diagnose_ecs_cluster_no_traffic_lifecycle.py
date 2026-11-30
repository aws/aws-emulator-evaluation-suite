"""e2e-ecsnt-diagnose-ecs-cluster-no-traffic-lifecycle."""

from __future__ import annotations

import json
import time
import contextlib
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-ecsnt-diagnose-ecs-cluster-no-traffic-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ['ec2', 'ecs', 'elbv2']

#: Teardown waits on dependents releasing: the ALB's ENIs before its subnets and groups, DRAINING
#: services before the cluster.
_TEARDOWN_DEADLINE_S = 480

#: FOUR phases, the floor. `setup` is omitted, not faked: scan.json's
#: scenario.setup_scripts is [] and the ecs stack this estate is carved from has no
#: BucketDeployment or seeding resource (its only custom resource is CDK's log-retention Lambda,
#: carved to plain AWS::Logs::LogGroup retention). The task ships no pre_invoke/ or post_invoke/
#: hook: it is read-only, with nothing to arrange and nothing to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ecsnt-ecs-stack" / "template.json"

#: VPC + two groups + roles + cluster + two task definitions + internal ALB + two target groups,
#: listeners and services; the ALB and the services' stabilisation dominate. Sized for a
#: throttled pool.
_STACK_DEADLINE_S = 1200


class _Trajectory:
    """The FROZEN solve sequence: SDK operations in first-issue order.

    The argv is provenance only and executed by nobody. The derivation (which services, which
    subnets, which VPC, what egress it has, which ALB sits in it) stays live in _solve and is
    asserted against the stack outputs.
    """

    OPS = (
        ("ecs", "ListServices"),
        ("ecs", "DescribeServices"),
        ("ecs", "DescribeTaskDefinition"),
        ("ec2", "DescribeSubnets"),
        ("ec2", "DescribeInternetGateways"),
        ("ec2", "DescribeNatGateways"),
        ("ec2", "DescribeVpcEndpoints"),
        ("ec2", "DescribeRouteTables"),
        ("elbv2", "DescribeLoadBalancers"),
    )

    UPSTREAM_ARGV = (
        "aws ecs list-services --cluster $CLUSTER --query serviceArns --output text",
        "aws ecs describe-services --services $SERVICE_ARNS --query services[].[serviceName,"
        "desiredCount,runningCount,taskDefinition]",
        "aws ecs describe-task-definition --task-definition $td --query "
        "taskDefinition.containerDefinitions[].image",
        "aws ecs describe-services --query services[].networkConfiguration.awsvpcConfiguration."
        "subnets[]",
        "aws ec2 describe-subnets --subnet-ids $FIRST_SUBNET --query Subnets[0].VpcId",
        "aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=$VPC_ID",
        "aws ec2 describe-nat-gateways --filter Name=vpc-id,Values=$VPC_ID "
        "Name=state,Values=available,pending",
        "aws ec2 describe-vpc-endpoints --filters Name=vpc-id,Values=$VPC_ID",
        "aws ec2 describe-route-tables --filters Name=vpc-id,Values=$VPC_ID --query "
        "length(RouteTables[].Routes[?DestinationCidrBlock=='0.0.0.0/0'][])",
        "aws elbv2 describe-load-balancers --query LoadBalancers[?VpcId=='$VPC_ID'].Scheme | [0]",
    )


@tags("axis:happy-path", "concern:e2e", "concern:deploy", "plane:control", "cap:c4")
def run(ctx) -> None:
    """Deploy an isolated two-service ECS/ALB estate by CloudFormation, diagnose it from the
    cluster name alone through a fixed Describe trajectory, confirm nothing ran before teardown,
    then destroy it down to the cluster reading INACTIVE and its task definitions gone.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer at all on this target, and this lifecycle's deploy and "
        "destroy phases are CloudFormation; the missing tool is cloudformation")
    trajectory = _Trajectory
    ecs = ctx.client("ecs")
    elb = ctx.client("elbv2")
    logs = ctx.client("logs")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        cl = ecs.describe_clusters(clusters=[out["ClusterName"]])["clusters"][0]
        assert (cl["status"], sorted(cl["capacityProviders"])) == (
            "ACTIVE", ["FARGATE", "FARGATE_SPOT"]), f"deployed cluster: {cl!r}"
        lb = elb.describe_load_balancers(LoadBalancerArns=[out["AlbArn"]])["LoadBalancers"][0]
        assert (lb["Scheme"], lb["VpcId"]) == ("internal", out["VpcId"]), f"deployed ALB: {lb!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["ClusterName"])
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}")
        want = {
            "services": sorted([f"{out['ClusterName']}-bluegreen", f"{out['ClusterName']}-rolling"]),
            "desired": 0, "running": 0, "images": ["public.ecr.aws/docker/library/nginx:1.30"],
            "subnets": sorted(out["SubnetIds"].split(",")), "vpc": out["VpcId"],
            "igws": 0, "nats": 0, "endpoints": 0, "default_routes": 0,
            "lbs": [(out["AlbArn"], "internal")],
        }
        assert answer == want, f"the diagnosis derived {answer!r}, the deployed stack is {want!r}"

    with j.phase("cleanup"):
        # COSMETIC for destroy (CloudFormation removes services, groups and log groups itself),
        # graded because it is the scenario cleanup's residue sweep: nothing the diagnosis left
        # behind ran. No task in either status, no target in either group, no log stream.
        for status in ("RUNNING", "STOPPED"):
            tasks = ecs.list_tasks(cluster=out["ClusterName"], desiredStatus=status)["taskArns"]
            assert tasks == [], f"the cluster holds {status} tasks: {tasks!r}"
        for key in ("RollingTargetGroupArn", "BlueGreenTargetGroupArn"):
            health = elb.describe_target_health(TargetGroupArn=out[key])["TargetHealthDescriptions"]
            assert health == [], f"{key} lists targets: {health!r}"
        for key in ("RollingLogGroup", "BlueGreenLogGroup"):
            groups = [g for g in logs.describe_log_groups(logGroupNamePrefix=out[key])["logGroups"]
                      if g["logGroupName"] == out[key]]
            assert [g.get("retentionInDays") for g in groups] == [7], f"{key}: {groups!r}"
            streams = logs.describe_log_streams(logGroupName=out[key])["logStreams"]
            assert streams == [], f"{key} holds streams with no task ever run: {streams!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}): the delete did not release them")
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        status = ecs.describe_clusters(clusters=[out["ClusterArn"]])["clusters"][0]["status"]
        assert status == "INACTIVE", f"the stack's cluster survived its stack: {status!r}"
        got_lb = _absent_error(lambda: elb.describe_load_balancers(
            LoadBalancerArns=[out["AlbArn"]]))
        assert got_lb == ("LoadBalancerNotFound", "One or more load balancers not found"), (
            f"the stack's ALB survived its stack (got {got_lb!r})")
        # A deleted stack DEREGISTERS its task definitions: they stay describable as INACTIVE
        # (that is the CloudFormation guarantee), and only DeleteTaskDefinitions removes them.
        tds = [out["RollingTaskDefinition"], out["BlueGreenTaskDefinition"]]
        ctx.on_cleanup(lambda: _delete_definitions_net(ctx, tds))
        states = [ecs.describe_task_definition(taskDefinition=t)["taskDefinition"]["status"]
                  for t in tds]
        assert states == ["INACTIVE", "INACTIVE"], f"the stack's task definitions: {states!r}"
        gone = ecs.delete_task_definitions(taskDefinitions=tds)
        assert not gone.get("failures"), f"DeleteTaskDefinitions: {gone['failures']!r}"


def _delete_definitions_net(ctx, tds: list[str]) -> None:
    """The on_cleanup slot for the destroy phase's DeleteTaskDefinitions, for a check that died
    before reaching it; a failed delete raises."""
    gone = ctx.client("ecs").delete_task_definitions(taskDefinitions=tds)
    assert not gone.get("failures"), f"DeleteTaskDefinitions: {gone['failures']!r}"


def _solve(ctx, cluster: str) -> tuple[dict, tuple]:
    """Return (the derived diagnosis, the ops fired)."""
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    fired: list[tuple[str, str]] = []

    def op(service: str, opname: str) -> None:
        if (service, opname) not in fired:
            fired.append((service, opname))

    op("ecs", "ListServices")
    arns = ecs.list_services(cluster=cluster)["serviceArns"]
    op("ecs", "DescribeServices")
    svcs = ecs.describe_services(cluster=cluster, services=arns)["services"]
    op("ecs", "DescribeTaskDefinition")
    images = sorted({c["image"] for s in svcs for c in ecs.describe_task_definition(
        taskDefinition=s["taskDefinition"])["taskDefinition"]["containerDefinitions"]})
    subnets = sorted({sn for s in svcs
                      for sn in s["networkConfiguration"]["awsvpcConfiguration"]["subnets"]})
    op("ec2", "DescribeSubnets")
    vpc = ec2.describe_subnets(SubnetIds=[subnets[0]])["Subnets"][0]["VpcId"]
    op("ec2", "DescribeInternetGateways")
    igws = ec2.describe_internet_gateways(Filters=[
        {"Name": "attachment.vpc-id", "Values": [vpc]}])["InternetGateways"]
    op("ec2", "DescribeNatGateways")
    nats = ec2.describe_nat_gateways(Filter=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "state", "Values": ["available", "pending"]}])["NatGateways"]
    op("ec2", "DescribeVpcEndpoints")
    endpoints = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc]}])[
        "VpcEndpoints"]
    op("ec2", "DescribeRouteTables")
    rts = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    op("elbv2", "DescribeLoadBalancers")
    lbs = [lb for page in elb.get_paginator("describe_load_balancers").paginate()
           for lb in page["LoadBalancers"] if lb["VpcId"] == vpc]
    answer = {
        "services": sorted(s["serviceName"] for s in svcs),
        "desired": sum(s["desiredCount"] for s in svcs),
        "running": sum(s["runningCount"] for s in svcs),
        "images": images, "subnets": subnets, "vpc": vpc,
        "igws": len(igws), "nats": len(nats), "endpoints": len(endpoints),
        "default_routes": sum(1 for rt in rts for r in rt["Routes"]
                              if r.get("DestinationCidrBlock") == "0.0.0.0/0"),
        "lbs": sorted((lb["LoadBalancerArn"], lb["Scheme"]) for lb in lbs),
    }
    return answer, tuple(fired)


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
    """Apply the carved template; register the delete BEFORE the create (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ecsnt-e2e-")
    tok = ctx.unique_name("sim2real-ecsnt-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for S6."""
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

    def _delete_net() -> None:
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in {
            "ClusterName": tok, "LoadBalancerName": tok, "RollingTargetGroupName": f"{tok}-r",
            "BlueGreenTargetGroupName": f"{tok}-b"}.items()],
        Tags=[{"Key": "sim2real", "Value": "ecsnt"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
                   description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE: read its stack events")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outs.get("ClusterName") == tok, f"the stack's outputs do not carry the run's names: {outs!r}"
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check: for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
