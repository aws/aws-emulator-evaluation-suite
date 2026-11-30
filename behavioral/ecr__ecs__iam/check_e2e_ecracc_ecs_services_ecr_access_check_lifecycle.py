"""e2e-ecracc-ecs-services-ecr-access-check-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-ecracc-ecs-services-ecr-access-check-lifecycle"

#: Names both `e2e` and `lifecycle`; the leading `deploy` requires a deployments/ directory.
GROUP = "deploy-e2e-lifecycle"

#: The SUBJECT services. cloudformation and ec2 are the deploy front-end and the subnet the
#: Fargate service needs, not what is under test.
SERVICES = ["ecr", "ecs", "iam"]

#: solve has nothing of its own to set up or tear down, so deploy/solve/cleanup/destroy is complete.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "ecracc-windows-fargate-service" / "template.json"

_STACK_DEADLINE_S = 900


class _Trajectory:
    """The FROZEN solve sequence, as SDK operations in first-issue order.

    Graded in order below: an emulator that fires an extra call or skips one fails. UPSTREAM_ARGV
    is the equivalent AWS CLI invocations, carried as data and never executed.
    """

    OPS = (
        ("ecs", "ListServices"),
        ("ecs", "DescribeServices"),
        ("ecs", "DescribeTaskDefinition"),
        ("iam", "ListAttachedRolePolicies"),
        ("iam", "ListRolePolicies"),
        ("ecr", "DescribeRepositories"),
    )

    UPSTREAM_ARGV = (
        "aws ecs list-services --cluster <cluster> --query serviceArns --output text",
        "aws ecs describe-services --cluster <cluster> --services <arns> "
        "--query services[].taskDefinition --output text",
        "aws ecs describe-task-definition --task-definition <td> "
        "--query taskDefinition.containerDefinitions[].image --output text",
        "aws ecs describe-task-definition --task-definition <td> "
        "--query taskDefinition.executionRoleArn --output text",
        "aws ecs describe-task-definition --task-definition <td> "
        "--query taskDefinition.taskRoleArn --output text",
        "aws iam list-attached-role-policies --role-name <task-role> "
        "--query AttachedPolicies[].PolicyName --output text",
        "aws iam list-role-policies --role-name <task-role> --query PolicyNames --output text",
        "aws ecr describe-repositories --repository-names <repo> "
        "--query repositories[0].repositoryUri --output text",
    )


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A frozen six-operation read-only walk derives, against a freshly deployed Fargate service,
    that its one revision has no execution role and a policy-free task role and so cannot pull its
    image — then proves the walk left the estate unchanged and that destroy releases it.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        for key in ("cluster", "repo", "td", "td_exec", "task_role"):
            assert est[key], f"stack produced no output for {key!r}: {est!r}"
        before = _snapshot(ctx, est)

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["cluster"], est["repo"])
        # The frozen sequence above is graded, not decorative.
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}")
        assert answer["service_count"] == 1, (
            f"the cluster holds one service; the walk found {answer['service_count']!r}")
        assert answer["task_definitions"] == [est["td"]], (
            f"the service runs the execution-role-free revision {est['td']!r}; the walk read "
            f"{answer['task_definitions']!r}")
        assert answer["images"] == [_IIS], f"the derived image set is {answer['images']!r}"
        assert answer["execution_roles"] == [None], (
            f"the revision has no execution role; the walk read {answer['execution_roles']!r}")
        assert answer["task_role_names"] == [est["task_role"]], (
            f"the task role the walk joined is {answer['task_role_names']!r}, the stack made "
            f"{est['task_role']!r}")
        assert answer["task_role_policies"] == [], (
            f"the task role must hold no policy; the walk listed {answer['task_role_policies']!r}")
        host, _, path = answer["repo_uri"].partition("/")
        assert path == est["repo"] and host.startswith(f"{ctx.account}.dkr.ecr.{ctx.region}."), (
            f"the resolved repository URI {answer['repo_uri']!r} must address {est['repo']!r} in "
            f"this account and region")
        assert answer["can_access"] is False, f"the derived verdict must be 'cannot access': {answer!r}"
        # The sibling revision is the counterfactual the verdict hinges on: same image, an
        # execution role holding the managed policy. The walk must not have used it.
        sib = ctx.client("ecs").describe_task_definition(
            taskDefinition=est["td_exec"])["taskDefinition"]
        assert sib.get("executionRoleArn"), f"the sibling revision must carry one: {sib!r}"

    with j.phase("cleanup"):
        # The walk is read-only and creates nothing, so the cleanup the replay owes is proof that
        # it changed nothing — the snapshot taken at the end of deploy must read back identically.
        after = _snapshot(ctx, est)
        assert after == before, f"the read-only walk changed the estate: {before!r} -> {after!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) — the delete did not release them")
        ecs = ctx.client("ecs")
        revs = [est["td"], est["td_exec"]]
        statuses = [ecs.describe_task_definition(taskDefinition=r)["taskDefinition"]["status"]
                    for r in revs]
        assert statuses == ["INACTIVE", "INACTIVE"], (
            f"destroying the stack deregisters its revisions; they read {statuses!r}")
        deleted = ecs.delete_task_definitions(taskDefinitions=revs)
        assert deleted.get("failures") == [], f"deleting the revisions failed: {deleted!r}"
        assert sorted(t["status"] for t in deleted["taskDefinitions"]) == [
            "DELETE_IN_PROGRESS", "DELETE_IN_PROGRESS"], f"revision delete returned {deleted!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== lifecycle plumbing =====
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


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ecracc-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the registered teardown below stays a real destroy."""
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
        for arn in state.get("revs") or []:
            _teardown(lambda a=arn: ctx.client("ecs").delete_task_definitions(taskDefinitions=[a]),
                      f"delete revision {arn}")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": "ecracc"}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=10.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    # The revisions outlive the stack as INACTIVE; the net deletes them after the stack is gone.
    state["revs"] = [outs[k] for k in ("WindowsTaskDefArn", "WindowsTaskDefWithExecutionRoleArn")
                     if outs.get(k)]
    return {"stack": stack, "cluster": outs.get("EcsClusterName", ""),
            "repo": outs.get("EcrRepositoryName", ""), "td": outs.get("WindowsTaskDefArn", ""),
            "td_exec": outs.get("WindowsTaskDefWithExecutionRoleArn", ""),
            "task_role": outs.get("TaskRoleName", ""), "destroy": _delete}


def _snapshot(ctx, est: dict) -> dict:
    """Every piece of state the walk reads, in comparable form."""
    ecs, ecr, iam = ctx.client("ecs"), ctx.client("ecr"), ctx.client("iam")
    arns = ecs.list_services(cluster=est["cluster"])["serviceArns"]
    svcs = ecs.describe_services(cluster=est["cluster"], services=arns)["services"] if arns else []
    family = est["td"].rsplit("/", 1)[1].rsplit(":", 1)[0]
    return {
        "services": sorted((s["serviceName"], s["taskDefinition"], s["desiredCount"]) for s in svcs),
        "revisions": ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"],
        "task_role": (iam.list_attached_role_policies(RoleName=est["task_role"])["AttachedPolicies"],
                      iam.list_role_policies(RoleName=est["task_role"])["PolicyNames"]),
        "lifecycle": json.loads(
            ecr.get_lifecycle_policy(repositoryName=est["repo"])["lifecyclePolicyText"]),
        "images": ecr.list_images(repositoryName=est["repo"])["imageIds"],
    }


def _solve(ctx, cluster: str, repo: str) -> tuple[dict, tuple]:
    """Replay the frozen walk; return (the derived answer, the ops it fired).

    Every value is DERIVED from what the previous call returned — the revisions from the services,
    the images and roles from the revisions, the role name from the ARN — so a frozen identity
    never stands in for a lookup. Returned rather than asserted so the grading stays in run().
    """
    ecs, ecr, iam = ctx.client("ecs"), ctx.client("ecr"), ctx.client("iam")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ecs", "ListServices")
    arns = [a for p in ecs.get_paginator("list_services").paginate(cluster=cluster)
            for a in p.get("serviceArns") or []]
    assert arns, f"the cluster {cluster!r} lists no service"
    op("ecs", "DescribeServices")
    tds = [s["taskDefinition"] for s in
           ecs.describe_services(cluster=cluster, services=arns)["services"]]
    images: set[str] = set()
    exec_roles: list = []
    role_names: list[str] = []
    policies: list[str] = []
    for td_arn in tds:
        op("ecs", "DescribeTaskDefinition")
        td = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
        images.update(c["image"] for c in td["containerDefinitions"])
        exec_roles.append(td.get("executionRoleArn"))
        name = (td.get("taskRoleArn") or "").rsplit("/", 1)[-1]
        role_names.append(name)
        op("iam", "ListAttachedRolePolicies")
        policies += [p["PolicyName"] for p in
                     iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]]
        op("iam", "ListRolePolicies")
        policies += iam.list_role_policies(RoleName=name)["PolicyNames"]
    op("ecr", "DescribeRepositories")
    uri = ecr.describe_repositories(repositoryNames=[repo])["repositories"][0]["repositoryUri"]
    answer = {
        "service_count": len(arns), "task_definitions": sorted(set(tds)),
        "images": sorted(images), "execution_roles": exec_roles, "task_role_names": role_names,
        "task_role_policies": policies, "repo_uri": uri,
        "can_access": any(exec_roles) or bool(policies),
    }
    return answer, tuple(fired)


# ===== helpers =====
_IIS = "mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2019"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return it (AssertionError on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency still draining, then raise.

    A NotFound counts as done; anything else re-raises once the retry budget is spent.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DeleteConflict", "ClusterContainsServicesException",
                                 "ClusterContainsTasksException", "UpdateInProgressException")
            if not retryable or time.monotonic() > deadline:
                raise AssertionError(f"{what}: {code}: {exc}") from exc
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
