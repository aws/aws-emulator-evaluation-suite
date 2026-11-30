"""escc-e2e-ecs-services-custom-configurations-lifecycle."""

from __future__ import annotations

import contextlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "escc-e2e-ecs-services-custom-configurations-lifecycle"

#: Both `e2e` and `lifecycle`: that pair is how the check lint tells this shape from the plain `lifecycle`
#: CRUD round trips. No leading `deploy` token: the estate is provisioned through the ECS and EC2
#: APIs, not through a template, so there is no deployments/ sibling for the check lint to require. As a
#: CloudFormation AWS::ECS::Service, CREATE would block on service
#: stabilisation of two Windows tasks pulling a multi-gigabyte IIS image; the API front-end
#: provisions the same service configuration without that wait.
GROUP = "e2e-lifecycle"

#: The task's SUBJECT service. EC2 supplies the VPC and subnet the awsvpc services need and is
#: infrastructure of the replay, not what is under test.
SERVICES = ["ecs"]

#: Four phases; each omission is a measurement:
#:   setup       — omitted. Nothing seeds state: the ECS estate has
#:                 no BucketDeployment or seeding resource; every setting the task reads is a
#:                 property of the service itself and lands in `deploy`.
#:   pre_invoke  — not applicable: the task ships no pre_invoke/ hook (has_pre_invoke: false).
#:   post_invoke — not applicable: the task ships no post_invoke/ hook; it is read-only
#:                 introspection with nothing to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: The declared waits. Fargate tasks for both services start on create (desiredCount 1 and 2) and
#: must stop before the subnet's ENIs are released, so cleanup and destroy carry long deadlines.
_DRAIN_DEADLINE_S = 900.0
_ENI_RELEASE_DEADLINE_S = 600.0

_LINUX_IMAGE = "public.ecr.aws/docker/library/busybox:latest"
_WINDOWS_IMAGE = "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019"

#: What the task's comparison calls the default for each of the five settings — the values the
#: solve tests every service against. The DEFAULT service below is created by omitting
#: every one of them except desiredCount, which the API refuses to default, so this also re-grades the
#: defaults through the task's own predicate.
_DEFAULTS = {"desiredCount": 1, "assignPublicIp": "DISABLED", "platformFamily": "Linux",
             "healthCheckGracePeriodSeconds": 0, "minimumHealthyPercent": 100}

#: The custom service's settings (Fargate: Windows Server 2019 Full task
#: definition, desiredCount 2, assignPublicIp true; the 60 s grace and 50% floor are set
#: explicitly).
_CUSTOM = {"desiredCount": 2, "assignPublicIp": "ENABLED",
           "platformFamily": "Windows-Server-2019-Full",
           "healthCheckGracePeriodSeconds": 60, "minimumHealthyPercent": 50}


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Deploy a default and a customised Fargate service, then derive which one departs from the
    defaults from a region-wide DescribeServices walk alone. A forced delete must then drain both
    to INACTIVE before the cluster, task definitions and network release.
    """
    trajectory = _Trajectory
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        got = {k: _five(_describe(ctx, est["cluster"], est[k])) for k in ("default", "custom")}
        assert got == {"default": _DEFAULTS, "custom": _CUSTOM}, (
            f"the deployed services must report the five compared settings as declared/defaulted; "
            f"got {got!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx)
        # The frozen sequence was sufficient, and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        mine = {n: v for (cl, n), v in answer.items() if cl == est["cluster_arn"]}
        assert sorted(mine) == [est["custom"]], (
            f"in the deployed cluster the predicate must flag exactly the customised service "
            f"{est['custom']!r}; it flagged {sorted(mine)!r}"
        )
        # Every value is derived live from DescribeServices; the comparison is against the
        # declaration, not against a frozen answer.
        assert mine[est["custom"]] == _CUSTOM, (
            f"the derived settings of {est['custom']!r} must be {_CUSTOM!r}; derived "
            f"{mine[est['custom']]!r}"
        )
        departures = sorted(k for k, v in mine[est["custom"]].items() if v != _DEFAULTS[k])
        assert departures == sorted(_DEFAULTS), (
            f"all five settings of the customised service must depart from the defaults; only "
            f"{departures!r} do"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING for destroy: the services' Fargate tasks hold ENIs in the subnet, and the
        # subnet cannot be deleted until every task has stopped and released its interface.
        assert est["drain"]() == 0, "the forced delete did not drain both services"
        statuses = {k: _describe(ctx, est["cluster"], est[k]).get("status")
                    for k in ("default", "custom")}
        assert statuses == {"default": "INACTIVE", "custom": "INACTIVE"}, (
            f"both deleted services must describe as INACTIVE; got {statuses!r}"
        )
        running = ctx.client("ecs").list_tasks(cluster=est["cluster"],
                                               desiredStatus="RUNNING")["taskArns"]
        assert running == [], f"no task may still be desired RUNNING after cleanup; got {running!r}"
        listed = ctx.client("ecs").list_services(cluster=est["cluster"])["serviceArns"]
        assert listed == [], f"the cluster must list no services after cleanup; got {listed!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "destroy did not release the cluster, task definitions and network"
        cl = ctx.client("ecs").describe_clusters(clusters=[est["cluster"]])
        statuses = [c.get("status") for c in cl.get("clusters") or []]
        assert statuses == ["INACTIVE"], (
            f"the deleted cluster must describe as INACTIVE; got {statuses!r} with failures "
            f"{cl.get('failures')!r}"
        )
        for arn in est["taskdefs"]:
            st = ctx.client("ecs").describe_task_definition(taskDefinition=arn)["taskDefinition"]
            assert st.get("status") == "DELETE_IN_PROGRESS", (
                f"the deleted task definition {arn!r} must report DELETE_IN_PROGRESS; got "
                f"{st.get('status')!r}"
            )
        got = _absent_error(lambda: ctx.client("ec2").describe_vpcs(VpcIds=[est["vpc"]]))
        want = ("InvalidVpcID.NotFound", f"The vpc ID '{est['vpc']}' does not exist")
        assert got == want, (
            f"the replay's VPC {est['vpc']!r} must be gone after destroy with the exact not-found "
            f"error; expected {want!r}, got {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====
# The trajectory's OPS are the fixed SDK calls the walk issues; the DERIVATION is not fixed: which
# service is customised, and each of its five values, are computed at run time from DescribeServices.
class _Trajectory:
    #: The operations the trajectory issues, in first-issue order.
    OPS = (
        ("ecs", "ListClusters"),
        ("ecs", "ListServices"),
        ("ecs", "DescribeServices"),
    )

    #: The AWS CLI equivalent of the solve; no step executes it.
    UPSTREAM_ARGV = (
        ("aws", "ecs", "list-clusters", "--region", "$REGION", "--query", "clusterArns[]",
         "--output", "text"),
        ("aws", "ecs", "list-services", "--region", "$REGION", "--cluster", "$CLUSTER", "--query",
         "serviceArns[]", "--output", "text"),
        ("aws", "ecs", "describe-services", "--region", "$REGION", "--cluster", "$CLUSTER",
         "--services", "$SVC", "--query",
         "services[0].[serviceName,desiredCount,networkConfiguration.awsvpcConfiguration."
         "assignPublicIp,platformFamily,healthCheckGracePeriodSeconds,"
         "deploymentConfiguration.minimumHealthyPercent]", "--output", "text"),
    )


def _five(s: dict) -> dict:
    """The five settings the task compares, read off one DescribeServices record."""
    awsvpc = (s.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
    return {
        "desiredCount": s.get("desiredCount"),
        "assignPublicIp": awsvpc.get("assignPublicIp"),
        "platformFamily": s.get("platformFamily"),
        "healthCheckGracePeriodSeconds": s.get("healthCheckGracePeriodSeconds"),
        "minimumHealthyPercent": (s.get("deploymentConfiguration") or {}).get("minimumHealthyPercent"),
    }


def _solve(ctx) -> tuple[dict, tuple]:
    """Walk every cluster and service in the region; return ({(cluster, name): five}, ops fired).

    A service is customised when ANY of the five settings differs from its default. Returned rather
    than asserted here so every comparison is graded in run().
    """
    ecs = ctx.client("ecs")
    fired: list[tuple[str, str]] = []

    def op(name: str) -> None:
        if ("ecs", name) not in fired:
            fired.append(("ecs", name))

    flagged: dict = {}
    op("ListClusters")
    clusters = [a for p in ecs.get_paginator("list_clusters").paginate() for a in p["clusterArns"]]
    for cluster in clusters:
        op("ListServices")
        services = [a for p in ecs.get_paginator("list_services").paginate(cluster=cluster)
                    for a in p["serviceArns"]]
        for svc in services:
            op("DescribeServices")
            found = ecs.describe_services(cluster=cluster, services=[svc]).get("services") or []
            if not found:
                continue
            five = _five(found[0])
            if any(five[k] != v for k, v in _DEFAULTS.items()):
                flagged[(cluster, found[0]["serviceName"])] = five
    return flagged, tuple(fired)


def _deploy(ctx) -> dict:
    """Provision the carved estate; every net is registered BEFORE the create it undoes."""
    ctx.verify_account_safety()
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-escc-e2e-net-")}]
    cluster = ctx.unique_name("sim2real-scn-escc-e2e-")
    names = {"default": ctx.unique_name("sim2real-scn-escc-e2e-default-"),
             "custom": ctx.unique_name("sim2real-scn-escc-e2e-custom-")}
    state = {"vpc": None, "subnet": None, "taskdefs": [], "drained": None, "destroyed": None}

    def _drain() -> int:
        """Force-delete both services and wait until they are INACTIVE with every task stopped."""
        if state["drained"] is not None:
            return state["drained"]
        for n in names.values():
            try:
                ecs.delete_service(cluster=cluster, service=n, force=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                         "ServiceNotActiveException",
                                                         "ClusterNotFoundException"):
                    raise

        def drained() -> bool:
            svcs = ecs.describe_services(cluster=cluster, services=list(names.values()))
            if any(s.get("status") != "INACTIVE" for s in svcs.get("services") or []):
                return False
            arns = [a for st in ("RUNNING", "STOPPED")
                    for a in ecs.list_tasks(cluster=cluster, desiredStatus=st)["taskArns"]]
            if not arns:
                return True
            tasks = []
            for i in range(0, len(arns), 100):
                tasks += ecs.describe_tasks(cluster=cluster, tasks=arns[i:i + 100])["tasks"]
            return all(t.get("lastStatus") == "STOPPED" for t in tasks)

        _poll(drained, bool, timeout_s=_DRAIN_DEADLINE_S, interval_s=10.0,
              description=f"both services in {cluster} INACTIVE with every task STOPPED")
        state["drained"] = 0
        return 0

    def _destroy() -> int:
        """Delete the cluster, the task definitions and the network. Idempotent by STATE."""
        if state["destroyed"] is not None:
            return state["destroyed"]
        try:
            ecs.delete_cluster(cluster=cluster)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise
        for arn in state["taskdefs"]:
            ecs.deregister_task_definition(taskDefinition=arn)
        if state["taskdefs"]:
            ecs.delete_task_definitions(taskDefinitions=state["taskdefs"])
        if state["subnet"]:
            _retry_dependency(lambda: ec2.delete_subnet(SubnetId=state["subnet"]))
        if state["vpc"]:
            _retry_dependency(lambda: ec2.delete_vpc(VpcId=state["vpc"]))
        state["destroyed"] = 0
        return 0

    ctx.on_cleanup(_destroy)  # BEFORE anything is created
    vpc = ec2.create_vpc(CidrBlock="10.92.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    state["vpc"] = vpc
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          description=f"vpc {vpc} available")
    state["subnet"] = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.92.1.0/24",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    cluster_arn = ecs.create_cluster(clusterName=cluster)["cluster"]["clusterArn"]
    linux = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-scn-escc-e2e-linux-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        containerDefinitions=[{"name": "web", "image": _LINUX_IMAGE, "essential": True,
                               "command": ["sleep", "3600"]}],
    )["taskDefinition"]["taskDefinitionArn"]
    state["taskdefs"].append(linux)
    windows = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-scn-escc-e2e-windows-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="1024", memory="2048",
        runtimePlatform={"operatingSystemFamily": "WINDOWS_SERVER_2019_FULL"},
        containerDefinitions=[{"name": "web", "image": _WINDOWS_IMAGE, "essential": True,
                               "memory": 1024, "cpu": 512, "portMappings": [{"containerPort": 80}]}],
    )["taskDefinition"]["taskDefinitionArn"]
    state["taskdefs"].append(windows)

    ctx.on_cleanup(_drain)  # BEFORE the services; pops before the destroy cleanup
    ecs.create_service(cluster=cluster, serviceName=names["default"], taskDefinition=linux,
                       desiredCount=1, launchType="FARGATE",
                       networkConfiguration={"awsvpcConfiguration": {"subnets": [state["subnet"]]}})
    ecs.create_service(cluster=cluster, serviceName=names["custom"], taskDefinition=windows,
                       desiredCount=2, launchType="FARGATE",
                       networkConfiguration={"awsvpcConfiguration": {
                           "subnets": [state["subnet"]], "assignPublicIp": "ENABLED"}},
                       healthCheckGracePeriodSeconds=60,
                       deploymentConfiguration={"minimumHealthyPercent": 50})
    return {"cluster": cluster, "cluster_arn": cluster_arn, "vpc": vpc,
            "taskdefs": list(state["taskdefs"]), "drain": _drain, "destroy": _destroy, **names}


def _describe(ctx, cluster: str, name: str) -> dict:
    resp = ctx.client("ecs").describe_services(cluster=cluster, services=[name])
    found = resp.get("services") or []
    assert len(found) == 1, (
        f"DescribeServices must return exactly {name!r}; got "
        f"{[s.get('serviceName') for s in found]!r} with failures {resp.get('failures')!r}"
    )
    return found[0]


def _retry_dependency(fn, *, timeout_s=_ENI_RELEASE_DEADLINE_S) -> None:
    """Retry ONE refusal — DependencyViolation while a Fargate ENI is still being released — with a
    bounded deadline. An already-gone resource ends the loop."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(2)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError (graded MISMATCH), and a non-assertion's original text is interpolated.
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
        """Printed from on_cleanup, so it survives a timeout."""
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


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
