"""e2e-install-efs-csi-fips-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

import yaml

from behavioral_harness import tags

CHECK = "e2e-install-efs-csi-fips-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service; cloudformation, iam and ec2 only provision the estate.
SERVICES = ["eks"]

#: No setup or pre_invoke phase: the estate seeds nothing. post_invoke is the task's rollback,
#: which deletes the add-on the solve installed.
PHASES = ("deploy", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "efs-fips-eks-cluster" / "template.json"
_ADDON = "aws-efs-csi-driver"
#: The EKS control plane alone takes 7-10 minutes to create and several to delete.
_STACK_DEADLINE_S = 1500.0
_ADDON_DEADLINE_S = 900.0
#: EKS's generic not-found message for a child resource of a cluster that exists.
_CHILD_NOT_FOUND = "The requested resource does not exist."
#: Zone ids EKS documents as unable to host a control plane; a subnet there fails CreateCluster
#: with UnsupportedAvailabilityZoneException.
_EKS_UNSUPPORTED_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "cac1-az3"})


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:representation",
      "plane:control", "cap:c4")
def run(ctx) -> None:
    """On a CFN-deployed node-less cluster the EFS CSI add-on installs DEGRADED at the default version
    with useFIPS true stored; deleting it is observable (not found, not listed, second delete refused),
    the cluster settles back, and the stack destroy leaves nothing."""
    trajectory = _Trajectory
    eks = ctx.client("eks")
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first so it runs last, even after a timeout

    with j.phase("deploy"):
        k8s = _default_cluster_version(eks)
        est = _deploy_estate(ctx, k8s, _two_subnets(ctx))
        cluster = est["cluster"]
        assert cluster, f"stack produced no ClusterName output: {est!r}"
        desc = eks.describe_cluster(name=cluster)["cluster"]
        assert (desc["status"], desc["version"]) == ("ACTIVE", k8s), (
            f"the deployed cluster is {desc['status']!r} at {desc['version']!r}, expected ACTIVE "
            f"at {k8s!r}"
        )
        before = _list_addons(eks, cluster)
        assert _ADDON not in before, f"a fresh cluster already lists {_ADDON}: {before!r}"

    made = _Made(ctx, cluster)
    ctx.on_cleanup(made.drop_net)  # registered before anything is created

    with j.phase("solve"):
        answer, fired = _solve(ctx, cluster, made)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert _ADDON in answer["listed"], f"ListAddons on {cluster} returned {answer['listed']!r}"
        addon = answer["addon"]
        # With no nodes the driver's pods cannot schedule, so the terminal state is DEGRADED with
        # the health issue that names why, not ACTIVE or CREATE_FAILED.
        assert addon["status"] == "DEGRADED", f"the add-on settled {addon['status']!r}"
        issues = [i.get("code") for i in (addon.get("health") or {}).get("issues") or []]
        assert issues == ["InsufficientNumberOfReplicas"], (
            f"a node-less install reports health issues {issues!r}"
        )
        stored = addon.get("configurationValues")
        assert isinstance(stored, str) and stored, f"configurationValues is {stored!r}"
        parsed = yaml.safe_load(stored)
        assert parsed == trajectory.CONFIG, (
            f"configurationValues {stored!r} parses to {parsed!r}, expected {trajectory.CONFIG!r}"
        )
        # No version was requested, so the install resolves to the catalog default for this
        # cluster's Kubernetes version.
        want = _default_addon_version(eks, k8s)
        assert addon["addonVersion"] == want, (
            f"the install resolved to {addon['addonVersion']!r}; the catalog default for {k8s} is "
            f"{want!r}"
        )
        arn_tail = addon["addonArn"].split(":addon/", 1)[-1].split("/")
        assert arn_tail[:2] == [cluster, _ADDON], f"addonArn {addon['addonArn']!r} names {arn_tail!r}"

    with j.phase("post_invoke"):
        assert made.drop() == 0, f"post_invoke could not remove {_ADDON} from {cluster}"
        gone = ("ResourceNotFoundException", _CHILD_NOT_FOUND)
        code = _absent_error(lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON))
        assert code == gone, (
            f"{_ADDON} still resolves after post_invoke (got {code!r}, expected {gone!r}) — the "
            f"restore is not observable"
        )
        listed = _list_addons(eks, cluster)
        assert _ADDON not in listed, f"{_ADDON} still lists after post_invoke: {listed!r}"
        # A second delete must be a refusal, not a 200.
        again = _absent_error(lambda: eks.delete_addon(clusterName=cluster, addonName=_ADDON))
        assert again == gone, f"a second rollback answered {again!r}, expected {gone!r}"

    with j.phase("cleanup"):
        settled = eks.describe_cluster(name=cluster)["cluster"]["status"]
        assert settled == "ACTIVE", f"the cluster is {settled!r} after the rollback"
        after = _list_addons(eks, cluster)
        assert after == before, f"the cluster lists {after!r} after cleanup, {before!r} at deploy"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        want = ("ValidationError", f"Stack with id {est['stack']} does not exist")
        assert code == want, (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}, expected {want!r})"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _Trajectory:
    """The solve sequence as SDK operations."""

    OPS: tuple = (
        ("eks", "CreateAddon"),
        ("eks", "DescribeAddon"),
        ("eks", "ListAddons"),
    )
    #: The configuration document the task installs, as the task writes it.
    CONFIG_JSON = '{"useFIPS": true}'
    CONFIG = {"useFIPS": True}
    #: The equivalent CLI invocation; not executed.
    UPSTREAM_ARGV: tuple = (
        "aws eks create-addon --cluster-name ${CLUSTER} --addon-name aws-efs-csi-driver "
        "--configuration-values '{\"useFIPS\": true}' --resolve-conflicts OVERWRITE",
    )


class _Made:
    """What the solve installs, and the idempotent function that removes it."""

    def __init__(self, ctx, cluster: str) -> None:
        self.ctx, self.cluster, self.installed, self.left = ctx, cluster, False, None

    def drop(self) -> int:
        """Delete the add-on and wait until it stops resolving; 0 when gone. Never raises."""
        from botocore.exceptions import ClientError

        if not self.installed:
            return 0
        if self.left is not None:
            return self.left
        eks = self.ctx.client("eks")
        try:
            eks.delete_addon(clusterName=self.cluster, addonName=_ADDON)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                print(f"delete_addon {self.cluster}/{_ADDON}: {exc}", file=sys.stderr)
                return 1
        deadline = time.monotonic() + _ADDON_DEADLINE_S
        while time.monotonic() < deadline:
            code = _absent_code(lambda: eks.describe_addon(clusterName=self.cluster,
                                                           addonName=_ADDON))
            if code == "ResourceNotFoundException":
                self.left = 0
                return 0
            time.sleep(2.0)
        print(f"{self.cluster}/{_ADDON} still resolves after {_ADDON_DEADLINE_S}s",
              file=sys.stderr)
        return 1

    def drop_net(self) -> None:
        """Cleanup wrapper around drop(); raises when the add-on is not confirmed gone."""
        try:
            rc = self.drop()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"add-on drop raised {type(exc).__name__}: {exc}") from exc
        if rc:
            raise RuntimeError(f"{self.cluster}/{_ADDON} was not confirmed deleted")


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _solve(ctx, cluster: str, made: _Made) -> tuple:
    """Run the solve sequence; return (the answer, the ops it fired)."""
    eks = ctx.client("eks")
    fired: list = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("eks", "CreateAddon")
    created = eks.create_addon(clusterName=cluster, addonName=_ADDON,
                               configurationValues=_Trajectory.CONFIG_JSON,
                               resolveConflicts="OVERWRITE")["addon"]
    made.installed = True
    assert created["status"] == "CREATING", f"CreateAddon answered status {created['status']!r}"

    wait_s = _budget_s(ctx, _ADDON_DEADLINE_S)
    deadline = time.monotonic() + wait_s
    while True:
        op("eks", "DescribeAddon")
        addon = eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"]
        if addon["status"] != "CREATING":
            break
        if time.monotonic() >= deadline and _budget_spent(ctx):
            raise TimeoutError(f"{_ADDON} leaving CREATING: the run budget ended first; not graded")
        assert time.monotonic() < deadline, (
            f"{_ADDON} still CREATING after {wait_s:.0f}s: {addon!r}"
        )
        time.sleep(2.0)

    op("eks", "ListAddons")
    listed = _list_addons(eks, cluster)
    return {"addon": addon, "listed": listed}, tuple(fired)


def _default_cluster_version(eks) -> str:
    versions = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"]
    assert len(versions) == 1, f"defaultOnly returned {len(versions)} versions: {versions!r}"
    return versions[0]["clusterVersion"]


def _default_addon_version(eks, k8s: str) -> str:
    addons = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s)["addons"]
    assert len(addons) == 1, f"lookup of {_ADDON} on {k8s} returned {len(addons)} add-ons"
    defaults = [
        v["addonVersion"] for v in addons[0]["addonVersions"]
        for c in v.get("compatibilities") or []
        if c.get("clusterVersion") == k8s and c.get("defaultVersion") is True
    ]
    assert len(defaults) == 1, f"{_ADDON} has {len(defaults)} default versions on {k8s}"
    return defaults[0]


def _list_addons(eks, cluster: str) -> list:
    out: list = []
    kwargs = {"clusterName": cluster}
    while True:
        resp = eks.list_addons(**kwargs)
        out.extend(resp.get("addons") or [])
        if not resp.get("nextToken"):
            return sorted(out)
        kwargs["nextToken"] = resp["nextToken"]


def _two_subnets(ctx) -> list:
    """Two shared-network subnets in distinct zones EKS can host a control plane in."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert vpcs, "the account has no shared network VPC; the pool guarantees one"
    subnets = []
    for page in ec2.get_paginator("describe_subnets").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpcs[0]["VpcId"]]}, {"Name": "subnet-id", "Values": ctx.network().subnet_ids}]):
        subnets.extend(page["Subnets"])
    by_zone = {}
    for s in sorted(subnets, key=lambda s: s["AvailabilityZoneId"]):
        if s["AvailabilityZoneId"] not in _EKS_UNSUPPORTED_ZONE_IDS:
            by_zone.setdefault(s["AvailabilityZoneId"], s["SubnetId"])
    picked = list(by_zone.values())[:2]
    assert len(picked) == 2, f"need two EKS-capable network subnets, found {by_zone!r}"
    return picked


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the message, since a check records one verdict."""

    def __init__(self, phases: tuple) -> None:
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


def _absent_error(fn) -> tuple:
    """(code, message) fn() raises, or ("<succeeded>", "") when it SUCCEEDS — for an absence."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<succeeded>", ""


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it SUCCEEDS — for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _stack_settles(ctx, stack: str, terminal: tuple) -> str:
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        status = _stack_status(ctx, stack)
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack} still {status!r} after {_STACK_DEADLINE_S}s")
        time.sleep(2.0)


def _deploy_estate(ctx, k8s: str, subnets: list) -> dict:
    """Create the estate stack, registering its delete before the create; return its outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-efsfips-")
    cluster = ctx.unique_name("sim2real-scn-efsfips-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        final = _stack_settles(ctx, stack, ("GONE", "DELETE_FAILED"))
        state["deleted"] = 0 if final == "GONE" else 1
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

    ctx.on_cleanup(_delete_net)  # before the create, so a check killed mid-apply leaves nothing
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(), Capabilities=["CAPABILITY_IAM"],
        Parameters=[
            {"ParameterKey": "ClusterName", "ParameterValue": cluster},
            {"ParameterKey": "KubernetesVersion", "ParameterValue": k8s},
            {"ParameterKey": "SubnetIds", "ParameterValue": ",".join(subnets)},
        ],
        Tags=[{"Key": "sim2real", "Value": "compute-and-data"}],
    )
    status = _stack_settles(ctx, stack, ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                         "ROLLBACK_FAILED", "GONE"))
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs") or []}
    return {"stack": stack, "cluster": outs.get("ClusterName", ""), "destroy": _delete}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
