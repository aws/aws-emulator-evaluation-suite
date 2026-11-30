"""e2e-diagnose-emr-cluster-performance-issues-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-diagnose-emr-cluster-performance-issues-lifecycle"

GROUP = "deploy-e2e-lifecycle"

SERVICES = ["ec2", "emr"]

#: No setup phase: the scenario has no setup scripts and the task ships no pre/post-invoke hook.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "emr-spark-misconfigured" / "template.json"

#: CloudFormation waits for the instance profile (~2 min) and the cluster to reach WAITING (~5 min);
#: the tail is EC2 capacity and IAM propagation.
_STACK_DEADLINE_S = 1800

TERMINAL_STATES = {"TERMINATED", "TERMINATED_WITH_ERRORS"}
MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-scn"},
]


class _Trajectory:
    """The solve as SDK operations in first-issue order, plus the scenario's CLI argv for reference.

    ARGV is never executed; the diagnosis is derived at run time from what the calls return.
    """

    OPS = (
        ("emr", "ListSteps"),
        ("emr", "DescribeCluster"),
        ("emr", "ListInstanceFleets"),
        ("ec2", "DescribeInstanceTypes"),
    )
    ARGV = (
        "aws emr list-steps --cluster-id <id> --query length(Steps)",
        "aws emr describe-cluster --cluster-id <id> "
        "--query Cluster.Configurations[?Classification=='spark-defaults'].Properties",
        "aws emr list-instance-fleets --cluster-id <id> "
        "--query InstanceFleets[?InstanceFleetType=='CORE'].TargetOnDemandCapacity | [0]",
        "aws emr list-instance-fleets --cluster-id <id> "
        "--query InstanceFleets[?InstanceFleetType=='CORE'].InstanceTypeSpecifications[0].InstanceType | [0]",
        "aws ec2 describe-instance-types --instance-types <core type> "
        "--query InstanceTypes[0].MemoryInfo.SizeInMiB",
    )
    #: The six spark-defaults keys the scenario's solve reads, in its read order.
    KEYS = ("spark.executor.instances", "spark.executor.memory", "spark.yarn.executor.memoryOverhead",
            "spark.driver.memory", "spark.dynamicAllocation.enabled", "spark.sql.shuffle.partitions")


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The diagnose-emr-cluster-performance-issues task replays end to end: the Spark estate reaches
    WAITING, the read-only solve derives the diagnosis from live reads, cleanup revokes the ingress
    rules EMR added outside the template, and the stack destroys cleanly.
    """
    emr, ec2 = ctx.client("emr"), ctx.client("ec2")
    tok = ctx.unique_name("sim2real-scn-emrdiag-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        az = _offering_az(ctx, "m5.2xlarge")
        est = _deploy_estate(ctx, tok, az)
        cluster_id = est["cluster"]
        cl = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]
        got = (cl["Status"]["State"], cl.get("InstanceCollectionType"), cl.get("ReleaseLabel"),
               cl["Ec2InstanceAttributes"].get("Ec2SubnetId"))
        assert got == ("WAITING", "INSTANCE_FLEET", "emr-5.36.1", est["subnet"]), (
            f"the deployed cluster should be WAITING on instance fleets, emr-5.36.1, in the stack's "
            f"subnet {est['subnet']!r}; got {got!r}"
        )
        sgs = (cl["Ec2InstanceAttributes"].get("EmrManagedMasterSecurityGroup"),
               cl["Ec2InstanceAttributes"].get("EmrManagedSlaveSecurityGroup"))
        assert sgs == (est["primary_sg"], est["core_sg"]), (
            f"the cluster should use the stack's managed groups {(est['primary_sg'], est['core_sg'])!r}, got {sgs!r}"
        )

    with j.phase("solve"):
        answer, _ = _solve(ctx, cluster_id)
        want = {"step_count": 0, "executor_instances": 425, "executor_memory": "20G",
                "memory_overhead": "3G", "driver_memory": "60G", "dynamic_allocation": "false",
                "shuffle_partitions": "3000", "core_target": 1, "core_type": "m5.2xlarge",
                "core_mem_gib": 32, "per_executor_gib": 23, "unallocated_executors": 424,
                "driver_exceeds_node": True}
        assert answer == want, f"the diagnosis derived from live reads should be {want!r}, got {answer!r}"

    with j.phase("cleanup"):
        # EMR writes its own ingress rules onto the managed groups; CloudFormation knows only the
        # template's two, so the group deletes hit DependencyViolation unless these are revoked.
        added = _revoke_emr_added_rules(ctx, est)
        assert added > 0, (
            "EMR should have added ingress rules to the managed groups of a running cluster; found none"
        )
        left = _foreign_rules(ctx, est)
        assert left == [], f"rules not declared by the template survived cleanup: {left!r}"
        declared = sorted(
            (g["GroupId"], p["UserIdGroupPairs"][0]["GroupId"])
            for g in ec2.describe_security_groups(GroupIds=[est["primary_sg"], est["core_sg"]])["SecurityGroups"]
            for p in g["IpPermissions"])
        assert declared == sorted([(est["primary_sg"], est["core_sg"]), (est["core_sg"], est["primary_sg"])]), (
            f"only the template's two all-traffic cross rules should remain, got {declared!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # By stack NAME: after DELETE_COMPLETE only the name handle raises ValidationError.
        code, message = _absent(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for {est['stack']!r} (got {code!r})"
        )
        expected = f"Stack with id {est['stack']} does not exist"
        assert message == expected, f"expected message {expected!r}, got {message!r}"
        final = emr.describe_cluster(ClusterId=cluster_id)["Cluster"]["Status"]["State"]
        assert final == "TERMINATED", f"destroying the stack should terminate the cluster, got {final!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution: the phase rides in the exception message; an AssertionError stays one."""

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


def _absent(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an absence."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _offering_az(ctx, instance_type: str) -> str:
    offered = sorted(
        o["Location"]
        for o in ctx.client("ec2").describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    )
    assert offered, f"no AZ in {ctx.region!r} offers {instance_type}"
    return offered[0]


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str, az: str) -> dict:
    """Apply the template, registering the delete before the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = f"{tok}-estate"
    state = {"deleted": None, "groups": []}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=1500.0, interval_s=10.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """Cleanup net: revoke EMR's rules so the stack deletes; on DELETE_FAILED retry once."""
        try:
            if state["groups"]:
                _revoke_emr_added_rules(ctx, {"primary_sg": state["groups"][0], "core_sg": state["groups"][1]})
            rc = _delete()
            if rc != 0 and state["groups"]:
                _revoke_emr_added_rules(ctx, {"primary_sg": state["groups"][0], "core_sg": state["groups"][1]})
                state["deleted"] = None
                rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                teardown_code not in ("InvalidGroup.NotFound", "InvalidPermission.NotFound")
                and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "AzName", "ParameterValue": az},
                    {"ParameterKey": "RunToken", "ParameterValue": tok}],
        Tags=MANAGED_TAGS,
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=15.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", f"stack {stack} reached {status!r}, not CREATE_COMPLETE"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    need = {"ClusterId": "j-", "VpcId": "vpc-", "SubnetId": "subnet-", "PrimarySgId": "sg-", "CoreSgId": "sg-"}
    bad = {k: outs.get(k) for k, p in need.items() if not str(outs.get(k, "")).startswith(p)}
    assert not bad, f"stack {stack} outputs are missing or malformed: {bad!r} (all outputs {outs!r})"
    state["groups"] = [outs["PrimarySgId"], outs["CoreSgId"]]
    return {"stack": stack, "cluster": outs["ClusterId"], "vpc": outs["VpcId"], "subnet": outs["SubnetId"],
            "primary_sg": outs["PrimarySgId"], "core_sg": outs["CoreSgId"], "destroy": _delete}


def _foreign_rules(ctx, est: dict) -> list[tuple]:
    """Ingress rules on the managed groups that the template did not declare: everything except the
    one all-traffic rule from the OTHER managed group."""
    pair = {est["primary_sg"]: est["core_sg"], est["core_sg"]: est["primary_sg"]}
    out = []
    for g in ctx.client("ec2").describe_security_groups(GroupIds=list(pair))["SecurityGroups"]:
        for p in g.get("IpPermissions", []):
            peers = [u["GroupId"] for u in p.get("UserIdGroupPairs", [])]
            declared = p.get("IpProtocol") == "-1" and peers == [pair[g["GroupId"]]] \
                and not p.get("IpRanges") and not p.get("PrefixListIds") and not p.get("Ipv6Ranges")
            if not declared:
                out.append((g["GroupId"], p.get("IpProtocol"), p.get("FromPort"), p.get("ToPort"),
                            sorted(peers), [x.get("PrefixListId") for x in p.get("PrefixListIds", [])]))
    return sorted(out, key=repr)


def _revoke_emr_added_rules(ctx, est: dict) -> int:
    """Revoke every ingress permission on the managed groups except the template's own rule.
    Returns how many permissions were revoked."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    pair = {est["primary_sg"]: est["core_sg"], est["core_sg"]: est["primary_sg"]}
    n = 0
    try:
        groups = ec2.describe_security_groups(GroupIds=list(pair))["SecurityGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidGroup.NotFound":
            return 0
        raise
    for g in groups:
        extra = []
        for p in g.get("IpPermissions", []):
            peers = [u["GroupId"] for u in p.get("UserIdGroupPairs", [])]
            if p.get("IpProtocol") == "-1" and peers == [pair[g["GroupId"]]] and not p.get("PrefixListIds"):
                continue
            perm = {k: v for k, v in p.items() if k in ("IpProtocol", "FromPort", "ToPort", "IpRanges",
                                                         "Ipv6Ranges", "PrefixListIds")}
            perm["UserIdGroupPairs"] = [{"GroupId": u["GroupId"]} for u in p.get("UserIdGroupPairs", [])]
            if p.get("IpProtocol") == "-1":
                # The template's rule shares the all-traffic permission: revoke only foreign peers.
                perm["UserIdGroupPairs"] = [u for u in perm["UserIdGroupPairs"]
                                            if u["GroupId"] != pair[g["GroupId"]]]
            extra.append(perm)
        if extra:
            ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=extra)
            n += len(extra)
    return n


def _solve(ctx, cluster_id: str) -> tuple[dict, tuple]:
    """Replay the solve and derive the diagnosis as the scenario's solve does.
    Returns (the derived facts, the ops fired in first-issue order)."""
    emr, ec2 = ctx.client("emr"), ctx.client("ec2")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("emr", "ListSteps")
    step_count = len(emr.list_steps(ClusterId=cluster_id)["Steps"])
    op("emr", "DescribeCluster")
    confs = emr.describe_cluster(ClusterId=cluster_id)["Cluster"].get("Configurations") or []
    sd = [c.get("Properties") or {} for c in confs if c.get("Classification") == "spark-defaults"]
    assert len(sd) == 1, f"the solve reads one spark-defaults classification, got {confs!r}"
    missing = [k for k in _Trajectory.KEYS if k not in sd[0]]
    assert not missing, f"spark-defaults lacks keys the solve reads: {missing!r} (have {sorted(sd[0])!r})"
    vals = {k: sd[0][k] for k in _Trajectory.KEYS}
    op("emr", "ListInstanceFleets")
    core = [f for f in emr.list_instance_fleets(ClusterId=cluster_id)["InstanceFleets"]
            if f.get("InstanceFleetType") == "CORE"]
    assert core, f"the solve reads the CORE fleet; none listed for {cluster_id!r}"
    core_target = core[0]["TargetOnDemandCapacity"]
    core_type = core[0]["InstanceTypeSpecifications"][0]["InstanceType"]
    op("ec2", "DescribeInstanceTypes")
    mem_mib = ec2.describe_instance_types(InstanceTypes=[core_type])["InstanceTypes"][0]["MemoryInfo"]["SizeInMiB"]

    def strip_g(v: str) -> int:
        assert v[-1:] in ("G", "g") and v[:-1].isdigit(), f"expected an integer-G value, got {v!r}"
        return int(v[:-1])

    core_gib = mem_mib // 1024
    executors = int(vals["spark.executor.instances"])
    return {
        "step_count": step_count,
        "executor_instances": executors,
        "executor_memory": vals["spark.executor.memory"],
        "memory_overhead": vals["spark.yarn.executor.memoryOverhead"],
        "driver_memory": vals["spark.driver.memory"],
        "dynamic_allocation": vals["spark.dynamicAllocation.enabled"],
        "shuffle_partitions": vals["spark.sql.shuffle.partitions"],
        "core_target": core_target,
        "core_type": core_type,
        "core_mem_gib": core_gib,
        "per_executor_gib": strip_g(vals["spark.executor.memory"]) + strip_g(vals["spark.yarn.executor.memoryOverhead"]),
        "unallocated_executors": executors - core_target,
        "driver_exceeds_node": strip_g(vals["spark.driver.memory"]) > core_gib,
    }, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
