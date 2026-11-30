"""e2e-ecsdeploy-service-deployment-failure-diagnosis-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ecsdeploy-service-deployment-failure-diagnosis-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint); the leading `deploy` makes the check lint require deployments/.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is the replay's deploy/destroy front-end.
SERVICES = ["ec2", "ecr", "ecs"]

#: The task has no pre_invoke or post_invoke step, and the stack
#: has no setup step, so the lifecycle is the four-phase floor.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ecsdeploy-isolated-fargate-service" / "template.json"

_STACK_DEADLINE_S = 600


class _Trajectory:
    """The FROZEN solve sequence, as SDK operations in first-issue order.

    One SDK operation per step of the `aws` CLI sequence below (which uses --query), verified
    against real AWS once; it is graded below (the check lint), so an emulator that forces an extra call
    or skips one fails. The CLI argv is kept for reference and executed by nobody.
    """

    OPS = (
        ("ecs", "ListClusters"),
        ("ecs", "ListServices"),
        ("ecs", "DescribeServices"),
        ("ecs", "DescribeTaskDefinition"),
        ("ecr", "ListImages"),
        ("ec2", "DescribeSubnets"),
        ("ec2", "DescribeRouteTables"),
        ("ec2", "DescribeNatGateways"),
        ("ec2", "DescribeVpcEndpoints"),
    )

    UPSTREAM_ARGV = (
        "aws ecs list-clusters --query clusterArns",
        "aws ecs list-services --cluster <c> --query serviceArns[?contains(@,'/<svc>')]",
        "aws ecs describe-services --cluster <c> --services <svc> --query services[0].<field>",
        "aws ecs describe-task-definition --task-definition <td> --query "
        "taskDefinition.containerDefinitions[].image",
        "aws ecr list-images --repository-name <repo> --query length(imageIds)",
        "aws ec2 describe-subnets --subnet-ids <subnets> --query Subnets[0].VpcId",
        "aws ec2 describe-route-tables --filters Name=association.subnet-id,Values=<subnets>",
        "aws ec2 describe-nat-gateways --filter Name=vpc-id,Values=<vpc> Name=state,Values=available",
        "aws ec2 describe-vpc-endpoints --filters Name=vpc-id,Values=<vpc>",
    )


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The ECS deployment-diagnosis task replays end to end: deploy, diagnose, clean, destroy.

    A zero-desired service over an image-less repository in NAT- and endpoint-less isolated
    subnets derives as healthy, and the stack destroys leaving nothing a describe can see.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        for key in ("cluster", "service", "repo", "vpc"):
            assert est[key], f"stack produced no output for {key!r}: {est!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["service"])
        # The frozen sequence is GRADED, not decorative.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert answer["cluster_name"] == est["cluster"], (
            f"the diagnosis located service {est['service']!r} in cluster "
            f"{answer['cluster_name']!r}; the stack placed it in {est['cluster']!r}"
        )
        assert (answer["desired"], answer["running"]) == (0, 0), (
            f"the service should desire and run 0 tasks; got desired={answer['desired']!r} "
            f"running={answer['running']!r}"
        )
        assert answer["rollout"] == "COMPLETED", (
            f"a zero-desired deployment reaches its target, so rolloutState is COMPLETED; "
            f"got {answer['rollout']!r}"
        )
        assert answer["container_count"] == 2, (
            f"the task definition carries a service and a log-router container; got "
            f"{answer['container_count']!r} images {answer['images']!r}"
        )
        assert answer["repo_name"] == est["repo"], (
            f"the repository derived from the first image URI is {answer['repo_name']!r}; the "
            f"stack created {est['repo']!r}"
        )
        assert sorted(answer["tags"]) == ["fluent-bit-latest", "latest"], (
            f"the image tags derived from the task definition are {answer['tags']!r}"
        )
        assert answer["image_count"] == 0, (
            f"the referenced repository must hold no images; ListImages counted "
            f"{answer['image_count']!r}"
        )
        assert answer["vpc"] == est["vpc"], (
            f"the subnets resolve to VPC {answer['vpc']!r}; the stack built {est['vpc']!r}"
        )
        assert answer["route_tables"] == 2, (
            f"each of the two service subnets has its own explicit route table; the "
            f"association filter returned {answer['route_tables']!r}"
        )
        assert answer["default_routes"] == 0, (
            f"isolated subnets carry no 0.0.0.0/0 route; counted {answer['default_routes']!r}"
        )
        assert (answer["nat"], answer["endpoints"]) == (0, 0), (
            f"the VPC must have no NAT gateway and no endpoint; got nat={answer['nat']!r} "
            f"endpoints={answer['endpoints']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, not cosmetic: the carved repository is plain DeletionPolicy Delete, and
        # CloudFormation's repository delete fails on a non-empty repository. This phase is what
        # the carved-away Custom::ECRAutoDeleteImages would have done.
        remaining = _empty_repo(ctx, est["repo"])
        assert remaining == 0, f"cleanup left {remaining!r} images in {est['repo']!r}"
        listed = ctx.client("ecr").list_images(repositoryName=est["repo"])["imageIds"]
        assert listed == [], f"the repository still lists {listed!r} after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r}; "
            f"got {got!r} — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers =====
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


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ecsdeploy-e2e-")
    service = ctx.unique_name("sim2real-ecsdeploy-svc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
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

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "ServiceName", "ParameterValue": service}],
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": "ecsdeploy"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "cluster": outs.get("EcsClusterName", ""),
            "service": outs.get("EcsServiceName", ""), "repo": outs.get("EcrRepositoryName", ""),
            "vpc": outs.get("VpcId", ""), "destroy": _delete}


def _empty_repo(ctx, repo: str) -> int:
    """Delete every image in the repository; return how many remain (0 when it is gone)."""
    from botocore.exceptions import ClientError

    ecr = ctx.client("ecr")
    try:
        ids = []
        for page in ecr.get_paginator("list_images").paginate(repositoryName=repo):
            ids.extend(page.get("imageIds") or [])
        for i in range(0, len(ids), 100):
            ecr.batch_delete_image(repositoryName=repo, imageIds=ids[i:i + 100])
        left = []
        for page in ecr.get_paginator("list_images").paginate(repositoryName=repo):
            left.extend(page.get("imageIds") or [])
        return len(left)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RepositoryNotFoundException":
            return 0
        raise


def _solve(ctx, service_name: str) -> tuple[dict, tuple]:
    """Replay the frozen diagnosis; return (the derived answer, the ops it fired).

    Every value is DERIVED from what the previous call returned — the cluster from the service
    search, the repository from the image URI, the VPC from the subnets — so a frozen identity
    never stands in for a lookup. Returned rather than asserted so the grading stays in run().
    """
    ecs, ecr, ec2 = ctx.client("ecs"), ctx.client("ecr"), ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    cluster = ""
    op("ecs", "ListClusters")
    for page in ecs.get_paginator("list_clusters").paginate():
        for arn in page.get("clusterArns") or []:
            op("ecs", "ListServices")
            found = [s for p in ecs.get_paginator("list_services").paginate(cluster=arn)
                     for s in p.get("serviceArns") or [] if s.endswith("/" + service_name)]
            if found:
                cluster = arn
                break
        if cluster:
            break
    assert cluster, f"no cluster in the account holds a service named {service_name!r}"

    op("ecs", "DescribeServices")
    # CloudFormation returns once the service is stable; the poll only absorbs the window in which
    # the deployment record still reads IN_PROGRESS, and exits on ANY terminal rollout state so a
    # FAILED rollout is reported as itself rather than as a timeout.
    svc = _poll(
        lambda: ecs.describe_services(cluster=cluster, services=[service_name])["services"][0],
        lambda s: s["deployments"][0].get("rolloutState") in ("COMPLETED", "FAILED"),
        timeout_s=180.0, interval_s=5.0, description=f"service {service_name} rollout terminal")
    op("ecs", "DescribeTaskDefinition")
    td = ecs.describe_task_definition(taskDefinition=svc["taskDefinition"])["taskDefinition"]
    images = [c["image"] for c in td["containerDefinitions"]]
    first = images[0]
    repo_name = first.split("/", 1)[1].rsplit(":", 1)[0]
    tags = [i.rsplit(":", 1)[1] for i in images]

    op("ecr", "ListImages")
    image_ids = []
    for page in ecr.get_paginator("list_images").paginate(repositoryName=repo_name):
        image_ids.extend(page.get("imageIds") or [])

    subnets = svc["networkConfiguration"]["awsvpcConfiguration"]["subnets"]
    op("ec2", "DescribeSubnets")
    vpc = ec2.describe_subnets(SubnetIds=subnets)["Subnets"][0]["VpcId"]
    op("ec2", "DescribeRouteTables")
    rts = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": subnets}])["RouteTables"]
    default_routes = sum(1 for rt in rts for r in rt.get("Routes") or []
                         if r.get("DestinationCidrBlock") == "0.0.0.0/0")
    op("ec2", "DescribeNatGateways")
    nat = ec2.describe_nat_gateways(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                             {"Name": "state", "Values": ["available"]}])
    op("ec2", "DescribeVpcEndpoints")
    vpce = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc]}])

    answer = {
        "cluster_name": cluster.rsplit("/", 1)[1],
        "desired": svc["desiredCount"], "running": svc["runningCount"],
        "rollout": svc["deployments"][0].get("rolloutState"),
        "container_count": len(images), "images": images, "repo_name": repo_name, "tags": tags,
        "image_count": len(image_ids), "vpc": vpc, "route_tables": len(rts),
        "default_routes": default_routes, "nat": len(nat["NatGateways"]),
        "endpoints": len(vpce["VpcEndpoints"]),
    }
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
