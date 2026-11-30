"""e2e-ecs-on-ec2-with-cloudmap-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-ecs-on-ec2-with-cloudmap-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The SUBJECT services. cloudformation is exercised hard, but as INFRASTRUCTURE of the
#: replay — the deploy/destroy front end — not as what is under test. ec2 appears only through the
#: run's own network the namespace associates with, which is estate rather than subject.
SERVICES = ["ecs", "servicediscovery"]

#: FIVE phases. There is no setup phase — the precondition is an EMPTY cluster, so there is no
#: state for one to establish — and no pre_invoke phase, since nothing needs a per-trial reset.
#: Deliberately a literal tuple rather than a dispatch table, so the destroy-before-apply ordering
#: below stays visible to a reader rather than hidden behind a subscript.
PHASES = ("deploy", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ecs-cluster-cloudmap-namespace" / "template.json"


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Five dependent phases, deploy through destroy, wiring ECS to Cloud Map on a fresh cluster.

    The namespace create is asynchronous and the teardown order — ECS, then Cloud Map, then
    namespace — is API-enforced, so a target that gets four of five phases right still fails.
    """
    # Bound as a namespace and read below, never a frozen value passed around; inlined here so
    # nothing outside this file can hand it another check's OPS.
    trajectory = _Trajectory

    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        cluster = est["cluster"]
        assert cluster and est["cluster_arn"], f"the stack did not produce its outputs: {est!r}"
        described = ecs.describe_clusters(clusters=[cluster])["clusters"]
        assert len(described) == 1 and described[0]["status"] == "ACTIVE", (
            f"the deployed cluster describes as {described!r}, expected one ACTIVE cluster"
        )
        assert described[0]["clusterArn"] == est["cluster_arn"], (
            f"DescribeClusters reports clusterArn {described[0]['clusterArn']!r}, the stack output "
            f"says {est['cluster_arn']!r}"
        )
        assert described[0]["activeServicesCount"] == 0, (
            f"a freshly deployed cluster already runs {described[0]['activeServicesCount']} "
            f"services"
        )
        assert ecs.list_container_instances(cluster=cluster)["containerInstanceArns"] == [], (
            "the deployed cluster has capacity; this carve deliberately provisions none, so every "
            "claim below is about wiring rather than placement"
        )

    with j.phase("solve"):
        made = _Made(ctx, cluster)
        ctx.on_cleanup(made.drop_all)  # net for phase 3, registered BEFORE anything is created
        answer, fired = _solve(ctx, cluster, made, trajectory)
        ns_id, ns_name = answer["namespace_id"], answer["namespace_name"]
        # The expected sequence is graded, not decorative: the comparison must use what _solve
        # actually fired.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )

        # Live-state criteria for the service, minus the one that needs capacity.
        svc = ecs.describe_services(cluster=cluster, services=[answer["service"]])["services"][0]
        assert svc["status"] == "ACTIVE", (
            f"the ECS service status is {svc['status']!r}, expected ACTIVE"
        )
        assert len(svc["serviceRegistries"]) == 1, (
            f"the service holds {len(svc['serviceRegistries'])} registries: "
            f"{svc['serviceRegistries']!r}, expected exactly one"
        )
        assert svc["serviceRegistries"][0] == {
            "registryArn": answer["registry_arn"],
            "containerName": answer["container"],
            "containerPort": trajectory.REGISTRY_CONTAINER_PORT,
        }, (
            f"the stored registry triplet is {svc['serviceRegistries'][0]!r}, expected the one the "
            f"trajectory sent"
        )
        assert svc["launchType"] == "EC2", (
            f"launchType is {svc.get('launchType')!r}; the task requires EC2, not Fargate"
        )
        assert svc["desiredCount"] == trajectory.SOLVE_DESIRED_COUNT, (
            f"desiredCount is {svc['desiredCount']!r}, the carve solves at "
            f"{trajectory.SOLVE_DESIRED_COUNT}"
        )

        # The registryArn is not merely echoed: it resolves into the namespace the trajectory
        # created, and publishes the record type ECS requires under bridge networking.
        registry = sd.get_service(Id=answer["registry_id"])["Service"]
        assert registry["NamespaceId"] == ns_id, (
            f"the registry resolves into namespace {registry.get('NamespaceId')!r}, expected the "
            f"one the trajectory created, {ns_id!r}"
        )
        namespace = sd.get_namespace(Id=ns_id)["Namespace"]
        assert namespace["Type"] == "DNS_PRIVATE", (
            f"the namespace the trajectory created has Type {namespace.get('Type')!r}, expected "
            f"DNS_PRIVATE"
        )
        assert namespace["Name"] == ns_name, (
            f"the namespace is named {namespace['Name']!r}, the trajectory asked for {ns_name!r}"
        )
        record_types = [r["Type"] for r in registry["DnsConfig"]["DnsRecords"]]
        assert record_types == [trajectory.REGISTRY_RECORD_TYPE], (
            f"the registry publishes {record_types!r}, expected "
            f"[{trajectory.REGISTRY_RECORD_TYPE!r}]"
        )

    with j.phase("post_invoke"):
        # Scale to zero, force-delete the ECS service, deregister the task-definition revisions,
        # deregister every Cloud Map instance, delete the Cloud Map service. The precondition
        # cluster and the namespace stay here; the next phase removes the namespace.
        #
        # The GRADED call is here on the happy path: a defect found only by the on_cleanup net above
        # can never fail the check, because run_cleanups discards the exception.
        assert made.drop_all() is True, "post_invoke did not drop what solve created"

        remaining = _service_names(ctx, cluster)
        assert answer["service"] not in remaining, (
            f"the ECS service {answer['service']!r} still appears in the cluster's paginated "
            f"ListServices output {remaining!r} — the restore is not observable"
        )
        code, message = _absent_error(lambda: sd.get_service(Id=answer["registry_id"]))
        assert (code, message) == ("ServiceNotFound", ""), (
            f"the Cloud Map service {answer['registry_id']!r} still resolves after post_invoke "
            f"(got {code!r}: {message!r})"
        )
        code, message = _absent_error(lambda: sd.get_namespace(Id=ns_id))
        assert (code, message) == ("NamespaceNotFound", ""), (
            f"the namespace {ns_id!r} still resolves after post_invoke (got {code!r}: {message!r}); "
            f"the delete this phase drives should have removed it, and only the precondition "
            f"cluster stays"
        )
        assert ecs.describe_clusters(clusters=[cluster])["clusters"][0]["status"] == "ACTIVE", (
            "post_invoke removed the precondition cluster, which this phase does not touch"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, and the API enforces it: phase 5 deletes the namespace through
        # CloudFormation, and DeleteNamespace raises ResourceInUse while any Cloud Map service is
        # still inside it — measured. post_invoke removed this task's own registry, so what this
        # phase asserts is that the namespace is EMPTY, which is precisely destroy's precondition.
        # Verified as a precondition rather than assumed, because a leftover service here turns
        # phase 5 into a DELETE_FAILED whose stack event names Route 53 and not the cause.
        assert _service_names(ctx, cluster) == [], (
            f"the cluster still holds ECS services {_service_names(ctx, cluster)!r}; DeleteCluster "
            f"raises ClusterContainsServicesException, so destroy would DELETE_FAILED with a stack "
            f"event that names the cluster and not the cause"
        )
        assert _task_definition_arns(ctx, answer["family"]) == [], (
            f"family {answer['family']!r} still has ACTIVE task-definition revisions "
            f"{_task_definition_arns(ctx, answer['family'])!r} after post_invoke deregistered them; "
            f"an ACTIVE revision is account-global state the stack cannot reclaim"
        )
        leftover = _namespace_ids_named(ctx, ns_name)
        assert leftover == [], (
            f"a Cloud Map namespace named {ns_name!r} still exists ({leftover!r}); it is not in the "
            f"stack, so nothing downstream of this phase would ever remove it — this is the "
            f"account-global residue the scenario cleanup exists for"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, never the data service's. A deleted
        # stack no longer describes its resources, and that IS what "the stack was destroyed"
        # means.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert (code, message) == (
            "ValidationError", f"Stack with id {est['stack']} does not exist"
        ), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}: {message!r}) — the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained supporting code =====
class _Trajectory:
    """Namespace for the frozen solve sequence; read as `trajectory.<NAME>` in run()."""

    #: The ops the trajectory issues, first occurrence only, in dependency order. The claim is
    #: that this sequence is SUFFICIENT and nothing outside it is needed. GetOperation is in the
    #: list because CreatePrivateDnsNamespace is asynchronous: a trajectory that skipped the poll
    #: would pass a NamespaceId of None to CreateService.
    OPS = (
        ("servicediscovery", "CreatePrivateDnsNamespace"),
        ("servicediscovery", "GetOperation"),
        ("servicediscovery", "CreateService"),
        ("ecs", "RegisterTaskDefinition"),
        ("ecs", "CreateService"),
    )

    #: The DNS record type an ECS service registry must publish under bridge/host networking. Frozen
    #: because it is a constant the SERVICE defines, not a value the task derives: an A record is
    #: rejected with InvalidParameterException, which has its own check.
    REGISTRY_RECORD_TYPE = "SRV"

    #: The container port the registry triplet couples to the task definition's portMappings. Note this
    #: is NOT the port that ends up in Cloud Map — hostPort 0 makes ECS register the ephemeral HOST
    #: port instead, which check_on_ec2_places_a_task_that_ecs_auto_registers_in_cloud_map grades.
    REGISTRY_CONTAINER_PORT = 80

    #: desiredCount this carve solves at, against an empty cluster with no capacity: the placement
    #: claim lives in the separate check that provisions its own instance.
    SOLVE_DESIRED_COUNT = 0


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, never a wrapper frame: the runner keeps only the last
    few formatted traceback entries. An AssertionError stays an AssertionError (the runner grades
    those MISMATCH and everything else ERROR), and a non-assertion's original text is interpolated,
    because `looks_like_not_up` matches on the string.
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


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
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


def _teardown(undo, *, gone=(), busy=(), budget_s=600.0):
    """A cleanup running undo(): not-found means gone, a draining dependency is retried, the rest raise."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code in busy and time.monotonic() < deadline:
                    time.sleep(10)
                    continue
                raise

    return run_undo


def _vpc(ctx) -> str:
    """A VPC of this check's own, with the DNS attributes a private namespace needs."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-vpc-")},
                                         {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), gone=("InvalidVpcID.NotFound",),
                             busy=("DependencyViolation",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc} available")
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    return vpc


def _service_names(ctx, cluster: str) -> list[str]:
    """Every ECS service name on the cluster, PAGINATED. The account is shared."""
    ecs = ctx.client("ecs")
    names = []
    for page in ecs.get_paginator("list_services").paginate(cluster=cluster):
        names.extend(arn.rsplit("/", 1)[-1] for arn in page["serviceArns"])
    return names


def _namespace_ids_named(ctx, name: str) -> list[str]:
    """Every Cloud Map namespace with this name, PAGINATED.

    Namespace names are account-global, so a leftover is invisible to the stack and collides with
    the next lease. Paginated because the account is shared and page one is not the answer.
    """
    sd = ctx.client("servicediscovery")
    return [n["Id"] for page in sd.get_paginator("list_namespaces").paginate()
            for n in page.get("Namespaces") or [] if n.get("Name") == name]


def _task_definition_arns(ctx, family: str) -> list[str]:
    """Every ACTIVE revision of one family, PAGINATED."""
    ecs = ctx.client("ecs")
    arns = []
    for page in ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status="ACTIVE"):
        arns.extend(page["taskDefinitionArns"])
    return arns


class _Made:
    """What the trajectory creates, and the ONE function that drops them.

    One idempotent-once-by-state function with two call sites: `drop_all()` graded in post_invoke
    on the happy path, and `on_cleanup(made.drop_all)` as the net if run() never gets there. Either
    way a failed delete raises, so ctx.on_cleanup's own exception handling is what keeps the net
    from ever masking the verdict.

    The order is REVERSE DEPENDENCY, not merely reverse creation, and the API enforces it: the ECS
    service has to go before the Cloud Map service (a live registration holds it), and the Cloud Map
    service before the namespace. It also has to WAIT — DeleteService on Cloud Map raises
    ResourceInUse until ECS has finished deregistering, measured at ~45 s when a task had placed.
    """

    def __init__(self, ctx, cluster: str) -> None:
        self.ctx, self.cluster = ctx, cluster
        self.service = self.registry_id = self.family = self.namespace_id = None
        self._dropped = False

    def drop_all(self) -> bool:
        """Idempotent-once by STATE. Returns True once every tracked resource is gone, else raises."""
        if self._dropped:
            return True
        ecs, sd = self.ctx.client("ecs"), self.ctx.client("servicediscovery")

        if self.service:
            try:
                ecs.update_service(cluster=self.cluster, service=self.service, desiredCount=0)
                ecs.delete_service(cluster=self.cluster, service=self.service, force=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                         "ServiceNotActiveException",
                                                         "ClusterNotFoundException"):
                    raise
            _poll(lambda: self.service not in _service_names(self.ctx, self.cluster),
                  lambda gone: gone, timeout_s=180.0, interval_s=3.0,
                  description=f"ECS service {self.service} left ListServices")

        if self.family:
            for arn in _task_definition_arns(self.ctx, self.family):
                ecs.deregister_task_definition(taskDefinition=arn)
                ecs.delete_task_definitions(taskDefinitions=[arn])

        if self.registry_id:
            def _drop_registry() -> None:
                for inst in sd.list_instances(ServiceId=self.registry_id).get("Instances") or []:
                    try:
                        sd.deregister_instance(ServiceId=self.registry_id, InstanceId=inst["Id"])
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "InstanceNotFound":
                            raise
                sd.delete_service(Id=self.registry_id)

            _teardown(_drop_registry, gone=("ServiceNotFound",), busy=("ResourceInUse",))()

        # LAST, because DeleteNamespace raises ResourceInUse until every service inside it is gone —
        # measured. This is reverse DEPENDENCY order, which LIFO gives only because the namespace was
        # created before the service it contains.
        if self.namespace_id:
            def _drop_namespace() -> None:
                op_id = sd.delete_namespace(Id=self.namespace_id)["OperationId"]
                try:
                    _poll(lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
                          lambda st: st in ("SUCCESS", "FAIL"),
                          timeout_s=300.0, interval_s=5.0,
                          description=f"DeleteNamespace operation {op_id} terminal")
                except AssertionError:
                    pass

            _teardown(_drop_namespace, gone=("NamespaceNotFound",), busy=("ResourceInUse",))()

        self._dropped = True
        return True


def _solve(ctx, cluster: str, made: _Made, trajectory) -> tuple[dict, tuple]:
    """Replay the expected sequence; return (what it made, the ops it fired).

    Returned rather than asserted here, so the comparison against `trajectory.OPS` is a graded
    assertion in run(): a helper-side assert cannot fail the check. The async namespace poll stays
    live — freezing its outcome would let this pass against a target that made
    CreatePrivateDnsNamespace synchronous.
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # The namespace belongs to this phase, not the deployed estate: the trajectory creates it
    # here, and the stack holds only the cluster. The VPC is one this check mints and tears down
    # itself, never the account's default VPC.
    vpc = _vpc(ctx)
    ns_name = ctx.unique_name("sim2real-scn-ns-") + ".local"
    op("servicediscovery", "CreatePrivateDnsNamespace")
    ns_op = sd.create_private_dns_namespace(Name=ns_name, Vpc=vpc,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["OperationId"]
    op("servicediscovery", "GetOperation")
    operation = _poll(
        lambda: sd.get_operation(OperationId=ns_op)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        timeout_s=300.0, interval_s=5.0,
        description=f"CreatePrivateDnsNamespace operation {ns_op} reached a terminal state",
    )
    assert operation["Status"] == "SUCCESS", (
        f"the namespace operation ended {operation['Status']!r}: {operation.get('ErrorCode')!r} "
        f"{operation.get('ErrorMessage')!r}"
    )
    ns_id = operation["Targets"]["NAMESPACE"]
    made.namespace_id = ns_id

    op("servicediscovery", "CreateService")
    registry = sd.create_service(
        Name=ctx.unique_name("sim2real-scn-sd-"), NamespaceId=ns_id,
        DnsConfig={"DnsRecords": [{"Type": trajectory.REGISTRY_RECORD_TYPE, "TTL": 60}]},
        HealthCheckCustomConfig={"FailureThreshold": 1},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Service"]
    made.registry_id = registry["Id"]

    op("ecs", "RegisterTaskDefinition")
    family = ctx.unique_name("sim2real-scn-td-")
    container = "sim2real-app"
    ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": container,
            "image": "public.ecr.aws/docker/library/nginx:1.30",
            "essential": True, "cpu": 128, "memory": 128,
            "portMappings": [{"containerPort": trajectory.REGISTRY_CONTAINER_PORT, "hostPort": 0,
                              "protocol": "tcp"}],
        }],
    )
    made.family = family

    op("ecs", "CreateService")
    service = ctx.unique_name("sim2real-scn-svc-")
    ecs.create_service(
        cluster=cluster, serviceName=service, taskDefinition=family,
        desiredCount=trajectory.SOLVE_DESIRED_COUNT, launchType="EC2",
        schedulingStrategy="REPLICA",
        serviceRegistries=[{"registryArn": registry["Arn"], "containerName": container,
                            "containerPort": trajectory.REGISTRY_CONTAINER_PORT}],
    )
    made.service = service

    return ({"service": service, "family": family, "container": container,
             "registry_arn": registry["Arn"], "registry_id": registry["Id"],
             "namespace_id": ns_id, "namespace_name": ns_name}, tuple(fired))


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-ecs-e2e-")
    cluster = ctx.unique_name("sim2real-scn-cl-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure.

        So the on_cleanup net below still performs a real destroy if run() never reaches the
        destroy phase.
        """
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=600.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body as destroy.

        A failed delete raises so ctx.on_cleanup records it in cleanup_detail instead of leaking
        silently.
        """
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "ClusterName", "ParameterValue": cluster}],
    )
    # Poll for ANY terminal state, then assert on success. Waiting only for CREATE_COMPLETE means a
    # ROLLBACK_COMPLETE stack spins the whole timeout and then reports a timeout instead of the
    # status that explains it.
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=600.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "cluster": outs.get("ClusterName", ""),
            "cluster_arn": outs.get("ClusterArn", ""), "destroy": _delete}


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
