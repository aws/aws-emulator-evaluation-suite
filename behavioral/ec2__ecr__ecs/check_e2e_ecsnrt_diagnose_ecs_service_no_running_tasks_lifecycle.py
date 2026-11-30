"""e2e-ecsnrt-diagnose-ecs-service-no-running-tasks-lifecycle."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import tarfile
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-ecsnrt-diagnose-ecs-service-no-running-tasks-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint); the leading `deploy` makes the check lint require deployments/.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is the deploy/destroy front-end of the replay.
SERVICES = ["ecs", "ecr", "ec2"]

#: The phases this task HAS, as a literal, each entered through `with j.phase(...)`.
#: `setup` is the scenario's setup_ecs_t3oo10okn.py (create the repository, push ONE tag); the task
#: ships no pre_invoke/ and no post_invoke/ hook, so neither phase is declared.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_STACK_DEADLINE_S = 1200

TEMPLATE = Path(__file__).parent / "deployments" / "ecsnrt-fault-estate" / "template.json"

#: The one tag the setup pushes, and the two the task definition references.
PUSHED = "dev_build_service_main"
REFERENCED = ("dev_build_service_latest", "dev_build_sidecar_latest")


class _Trajectory:
    """The FROZEN solve sequence, as SDK operations in issue order."""

    OPS = (
        ("ecs", "DescribeServices"),
        ("ecs", "DescribeTaskDefinition"),
        ("ecr", "ListImages"),
        ("ecs", "ListContainerInstances"),
    )
    ARGV = (
        "aws ecs describe-services --cluster $CLUSTER --services $SERVICE --query "
        "services[0].{desired:desiredCount,taskDef:taskDefinition,cps:capacityProviderStrategy,launchType:launchType}",
        "aws ecs describe-task-definition --task-definition $TASKDEF --query taskDefinition.containerDefinitions[].image",
        "aws ecr list-images --repository-name $ECR_REPO --query imageIds[].imageTag",
        "aws ecs list-container-instances --cluster $CLUSTER --query length(containerInstanceArns)",
    )


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a service with no capacity and a task definition referencing tags absent from its
    repository, then walk DescribeServices -> DescribeTaskDefinition -> ListImages ->
    ListContainerInstances to recover all three blockers from the deployed state alone."""
    ecs, ecr = ctx.client("ecs"), ctx.client("ecr")
    repo = ctx.unique_name("sim2real-ecsnrt-e2e-repo-")
    blobs = _image_blobs()

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    held: dict = {}
    # Registered BEFORE the stack's own net, so it pops AFTER it: CloudFormation only DEREGISTERS
    # the revision on delete, and an INACTIVE revision can only be deleted once the stack is gone.
    ctx.on_cleanup(lambda: _delete_revision_net(ctx, held))

    with j.phase("deploy"):
        est = _deploy_estate(ctx, repo)
        out = est["out"]
        held["arn"] = out.get("TaskDefinitionArn")
        missing = sorted(k for k in ("AppClusterName", "ServiceName", "TaskDefinitionArn",
                                     "AutoScalingGroupName", "CapacityProviderName") if not out.get(k))
        assert missing == [], f"the stack produced no {missing!r} output: {out!r}"
        c = ecs.describe_clusters(clusters=[out["AppClusterName"]])["clusters"][0]
        assert (c["capacityProviders"], c["defaultCapacityProviderStrategy"], c["registeredContainerInstancesCount"]) == \
            ([out["CapacityProviderName"]], [], 0), (
                f"the app cluster is (providers, default, instances) "
                f"{(c['capacityProviders'], c['defaultCapacityProviderStrategy'], c['registeredContainerInstancesCount'])!r}")

    with j.phase("setup"):
        # The scenario's setup: create the repository the stack only references, push ONE tag.
        # Run TWICE: the framework reruns setup after a partial failure, so it must converge.
        ctx.on_cleanup(lambda: _delete_repo_net(ctx, repo))
        first = _seed(ctx, repo, blobs)
        second = _seed(ctx, repo, blobs)
        assert first == second == [(PUSHED, blobs["digest"])], (
            f"the seeding is not idempotent: first {first!r}, second {second!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, out["AppClusterName"], out["ServiceName"])
        # The frozen sequence is graded, not decorative.
        assert fired == _Trajectory.OPS, f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        want = {"desired": 0, "launch_type": "EC2", "strategy": 0, "task_definition": out["TaskDefinitionArn"],
                "repository": repo, "referenced": sorted(REFERENCED), "available": [PUSHED],
                "missing": sorted(REFERENCED), "instances": 0}
        assert answer == want, f"the diagnosis derived {answer!r}, the deployed fault is {want!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING for zero residue: the stack never owned the repository, so destroy would
        # leave it (and its image) behind.
        assert _delete_repo(ctx, repo) == 0, f"repository {repo} could not be deleted"
        code, message = _absent_error(lambda: ecr.describe_repositories(repositoryNames=[repo]))
        assert code == "RepositoryNotFoundException", f"the deleted repository still describes (got {code!r})"
        assert message == f"The repository with name '{repo}' does not exist in the registry with id '{ctx.account}'", (
            f"unexpected message: {message!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} (got {code!r})"
        )
        assert message == f"Stack with id {est['stack']} does not exist", f"unexpected message: {message!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"
        # The stack deregistered its revision but cannot delete it; release it so destroy leaves
        # nothing an owning service can still list as ours.
        rev = ecs.describe_task_definition(taskDefinition=out["TaskDefinitionArn"])["taskDefinition"]["status"]
        assert rev == "INACTIVE", f"after stack deletion the revision is {rev!r}, expected INACTIVE"
        gone = ecs.delete_task_definitions(taskDefinitions=[out["TaskDefinitionArn"]])
        held["done"] = True
        assert gone["failures"] == [], f"DeleteTaskDefinitions reported {gone['failures']!r}"
        assert [t["status"] for t in gone["taskDefinitions"]] == ["DELETE_IN_PROGRESS"], (
            f"the released revision reads {[t['status'] for t in gone['taskDefinitions']]!r}"
        )


def _solve(ctx, cluster: str, service: str) -> tuple[dict, tuple]:
    """Replay the frozen walk; return (the derived diagnosis, the ops fired). Every hop's identifier
    comes from the previous hop's response: the repository is parsed out of the image reference."""
    ecs, ecr = ctx.client("ecs"), ctx.client("ecr")
    fired: list[tuple[str, str]] = []

    fired.append(("ecs", "DescribeServices"))
    svc = ecs.describe_services(cluster=cluster, services=[service])["services"][0]
    fired.append(("ecs", "DescribeTaskDefinition"))
    images = [c["image"] for c in ecs.describe_task_definition(
        taskDefinition=svc["taskDefinition"])["taskDefinition"]["containerDefinitions"]]
    repos = {i.rsplit(":", 1)[0].rsplit("/", 1)[-1] for i in images}
    assert len(repos) == 1, f"the containers reference {len(repos)} repositories: {sorted(repos)!r}"
    referenced = sorted({i.rsplit(":", 1)[1] for i in images})
    fired.append(("ecr", "ListImages"))
    available = sorted(i["imageTag"] for i in ecr.list_images(repositoryName=next(iter(repos)))["imageIds"]
                       if i.get("imageTag"))
    fired.append(("ecs", "ListContainerInstances"))
    instances = len(ecs.list_container_instances(cluster=cluster)["containerInstanceArns"])
    answer = {"desired": svc["desiredCount"], "launch_type": svc.get("launchType"),
              "strategy": len(svc.get("capacityProviderStrategy") or []),
              "task_definition": svc["taskDefinition"], "repository": next(iter(repos)),
              "referenced": referenced, "available": available,
              "missing": sorted(set(referenced) - set(available)), "instances": instances}
    return answer, tuple(fired)


def _seed(ctx, repo: str, blobs: dict) -> list:
    """Create the repository if absent and put the one tag if absent; return what ListImages shows."""
    from botocore.exceptions import ClientError

    ecr = ctx.client("ecr")
    try:
        ecr.create_repository(repositoryName=repo)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryAlreadyExistsException":
            raise
    try:
        _push(ctx, repo, blobs, PUSHED)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ImageAlreadyExistsException":
            raise
    return sorted((i.get("imageTag"), i["imageDigest"]) for i in ecr.list_images(repositoryName=repo)["imageIds"])


def _delete_repo(ctx, repo: str) -> int:
    from botocore.exceptions import ClientError

    try:
        ctx.client("ecr").delete_repository(repositoryName=repo, force=True)
    except ClientError as exc:
        return 0 if exc.response["Error"]["Code"] == "RepositoryNotFoundException" else 1
    return 0


def _delete_repo_net(ctx, repo: str) -> None:
    """The on_cleanup slot of the graded cleanup: a failed delete raises."""
    if _delete_repo(ctx, repo) != 0:
        raise RuntimeError(f"repository {repo} could not be deleted")


def _delete_revision_net(ctx, held: dict) -> None:
    """The on_cleanup slot of the graded revision release: a failed delete raises."""
    if held.get("done") or not held.get("arn"):
        return
    ecs = ctx.client("ecs")
    ecs.deregister_task_definition(taskDefinition=held["arn"])
    failures = ecs.delete_task_definitions(taskDefinitions=[held["arn"]]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {held['arn']} teardown failed: {failures}")


def _image_blobs() -> dict:
    """A minimal single-layer image built in memory (layer, config, schema-2 manifest)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"hello\n"
        info = tarfile.TarInfo("hello.txt")
        info.size, info.mtime = len(data), 0
        tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    layer = gzip.compress(raw, mtime=0)
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Entrypoint": ["/nonexistent"]},
                         "rootfs": {"type": "layers", "diff_ids": [_sha(raw)]}}, separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(config),
                   "digest": _sha(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(layer),
                    "digest": _sha(layer)}],
    }, separators=(",", ":"))
    return {"layer": layer, "config": config, "manifest": manifest, "digest": _sha(manifest.encode())}


def _sha(blob: bytes) -> str:
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def _push(ctx, repo: str, blobs: dict, tag: str) -> str:
    """Upload whichever blobs are missing through the ECR layer API, then put the manifest."""
    ecr = ctx.client("ecr")
    have = {l["layerDigest"] for l in ecr.batch_check_layer_availability(
        repositoryName=repo, layerDigests=[_sha(blobs["layer"]), _sha(blobs["config"])])["layers"]
        if l["layerAvailability"] == "AVAILABLE"}
    for blob in (blobs["layer"], blobs["config"]):
        if _sha(blob) in have:
            continue
        uid = ecr.initiate_layer_upload(repositoryName=repo)["uploadId"]
        ecr.upload_layer_part(repositoryName=repo, uploadId=uid, partFirstByte=0,
                              partLastByte=len(blob) - 1, layerPartBlob=blob)
        ecr.complete_layer_upload(repositoryName=repo, uploadId=uid, layerDigests=[_sha(blob)])
    return ecr.put_image(repositoryName=repo, imageManifest=blobs["manifest"], imageTag=tag)["image"]["imageId"]["imageDigest"]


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
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx, repo: str) -> dict:
    """Apply the template; register the delete BEFORE the create and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-ecsnrt-e2e-")
    zones = ctx.client("ec2").describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    assert zones, f"no available AZ in {ctx.region!r}"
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
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "Token", "ParameterValue": stack},
                    {"ParameterKey": "AvailabilityZone", "ParameterValue": zones[0]["ZoneName"]},
                    {"ParameterKey": "RepositoryName", "ParameterValue": repo}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=10.0, description=f"stack {stack} reached a terminal state")
    if status != "CREATE_COMPLETE":
        events = cfn.describe_stack_events(StackName=stack)["StackEvents"]
        why = [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events if "FAILED" in e["ResourceStatus"]][:5]
        raise AssertionError(f"stack {stack} reached {status!r}, not CREATE_COMPLETE: {why!r}")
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
