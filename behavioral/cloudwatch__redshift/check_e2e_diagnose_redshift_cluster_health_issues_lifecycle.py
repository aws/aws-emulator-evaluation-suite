"""e2e-diagnose-redshift-cluster-health-issues-lifecycle."""

from __future__ import annotations

import contextlib
import json
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-diagnose-redshift-cluster-health-issues-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation only deploys the estate; it is not under test.
SERVICES = ["cloudwatch", "redshift"]

PHASES = ("deploy", "solve", "cleanup", "destroy")

#: The longest single wait (stack create with its cluster, stack delete, the alarm's first
#: evaluation); a ceiling to fail at, never an asserted latency.
_ROUND_DEADLINE_S = 1200

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "redshift-health" / "template.json"

_NODE_TYPES = ("ra3.large", "ra3.xlplus", "dc2.large")
#: The cluster-wide alarm uses 60 s so its first evaluation fits the deadline. The leader alarm
#: keeps 1800 s: it never evaluates either way, which is the point.
_ALL_PERIOD_S = 60
_LEADER_PERIOD_S = 1800
_POLL_S = 2.0


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


class _Trajectory:
    """The fixed read-only diagnosis: the equivalent CLI reads as SDK operations, in order.

    DescribeClusters has no ClusterType member, so single-node is derived from NumberOfNodes and
    ClusterNodes. UPSTREAM_ARGV is documentation only and is never executed.
    """

    OPS = (
        ("redshift", "DescribeClusters"),
        ("cloudwatch", "DescribeAlarmsForMetric"),
    )
    #: The two DescribeAlarmsForMetric lookups: cluster-wide, then leader.
    LOOKUPS = (("ClusterIdentifier",), ("ClusterIdentifier", "NodeID"))
    UPSTREAM_ARGV = (
        "aws redshift describe-clusters --cluster-identifier $CLUSTER --query "
        "Clusters[0].{ClusterStatus,ClusterAvailabilityStatus,ClusterType,NumberOfNodes,"
        "ClusterNodes[].NodeRole}",
        "aws cloudwatch describe-alarms-for-metric --namespace AWS/Redshift --metric-name "
        "HealthStatus --dimensions Name=ClusterIdentifier,Value=$CLUSTER --query "
        "MetricAlarms[0].{AlarmName,StateValue,ComparisonOperator,Threshold}",
        "aws cloudwatch describe-alarms-for-metric --namespace AWS/Redshift --metric-name "
        "HealthStatus --dimensions Name=ClusterIdentifier,Value=$CLUSTER Name=NodeID,Value=Leader "
        "--query MetricAlarms[0].{AlarmName,StateValue}",
    )


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:happy-path", "concern:deploy", "concern:e2e", "concern:metrics", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Deploy a single-node cluster whose misconfigured health alarm fires, diagnose it, destroy.

    The leader alarm stays INSUFFICIENT_DATA (no NodeID=Leader series); diagnosis mutates nothing.
    """
    assert not _cloudformation_unavailable(ctx), (
        "CloudFormation does not answer on this target; the lifecycle's deploy front-end is missing"
    )
    tok = ctx.unique_name("sim2real-rshealth-")
    cw = ctx.client("cloudwatch")
    rs = ctx.client("redshift")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first, so it runs last and prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok, _node_type(rs))
        out = est["outputs"]
        want_out = {"GlobalClusterIdentifier", "GlobalClusterEndpoint", "ParameterGroupName",
                    "GlobalHealthAllAlarmName", "GlobalHealthLeaderAlarmName"}
        assert set(out) == want_out, f"stack outputs are {sorted(out)!r}, expected {sorted(want_out)!r}"
        cluster = out["GlobalClusterIdentifier"]
        assert cluster == f"{tok}-global", f"the cluster output {cluster!r} is not the minted name"
        c = _cluster(rs, cluster)
        assert (c["ClusterStatus"], c["ClusterParameterGroups"][0]["ParameterGroupName"]) == (
            "available", out["ParameterGroupName"]), (
            f"CREATE_COMPLETE should mean an available cluster on the stack's parameter group: "
            f"{(c['ClusterStatus'], c['ClusterParameterGroups'])!r}"
        )
        alarms = {k: _alarm(cw, out[k]) for k in ("GlobalHealthAllAlarmName",
                                                  "GlobalHealthLeaderAlarmName")}
        got = {k: (a["Period"], a["Threshold"], a["ComparisonOperator"], len(a["Dimensions"]))
               for k, a in alarms.items()}
        assert got == {"GlobalHealthAllAlarmName": (_ALL_PERIOD_S, 0.5, "GreaterThanThreshold", 1),
                       "GlobalHealthLeaderAlarmName": (_LEADER_PERIOD_S, 1.0, "LessThanThreshold", 2)}, (
            f"the deployed alarms read {got!r}"
        )
        # The misconfigured alarm must reach ALARM from the healthy cluster's own HealthStatus
        # datapoints; nothing forces the state.
        fired = _poll(lambda: _alarm(cw, out["GlobalHealthAllAlarmName"])["StateValue"],
                      lambda s: s == "ALARM", timeout_s=_budget_s(ctx, _ROUND_DEADLINE_S),
                      interval_s=_POLL_S, ctx=ctx,
                      description="the cluster-wide health alarm firing on a healthy cluster")
        assert fired == "ALARM", f"alarm state {fired!r}"
        before = _estate_snapshot(rs, cw, cluster, out)

    with j.phase("solve"):
        answer, fired_ops = _solve(ctx, cluster)
        assert fired_ops == _Trajectory.OPS, (
            f"the trajectory fired {fired_ops!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert (answer["status"], answer["availability"]) == ("available", "Available"), (
            f"the agent should find the cluster itself healthy, read {answer!r}"
        )
        assert (answer["nodes"], answer["roles"]) == (1, ["SHARED"]), (
            f"the agent should find one SHARED node, read {(answer['nodes'], answer['roles'])!r}"
        )
        a, ldr = answer["all"], answer["leader"]
        assert a["AlarmName"] == out["GlobalHealthAllAlarmName"], (
            f"the cluster-wide lookup found {a['AlarmName']!r}, not the stack's cluster-wide alarm"
        )
        assert ldr["AlarmName"] == out["GlobalHealthLeaderAlarmName"], (
            f"the leader lookup found {ldr['AlarmName']!r}, not the stack's leader alarm"
        )
        assert (a["StateValue"], a["ComparisonOperator"], a["Threshold"]) == (
            "ALARM", "GreaterThanThreshold", 0.5), f"the firing alarm reads {a!r}"
        assert ldr["StateValue"] == "INSUFFICIENT_DATA", (
            f"the leader alarm of a single-node cluster should have no data, reads {ldr!r}"
        )
        # A healthy cluster reports 1.0, which breaches GreaterThanThreshold 0.5, so the operator
        # is the root cause; LessThanThreshold at the same threshold would not fire.
        assert answer["root_cause"] == {"alarm": out["GlobalHealthAllAlarmName"],
                                        "operator": "GreaterThanThreshold",
                                        "fix": "LessThanThreshold"}, (
            f"the derived root cause is {answer['root_cause']!r}"
        )

    with j.phase("cleanup"):
        # Nothing needs emptying before destroy; this asserts the diagnosis mutated nothing.
        after = _estate_snapshot(rs, cw, cluster, out)
        assert after == before, (
            f"the estate moved across a READ-ONLY solve: {before!r} -> {after!r}"
        )

    with j.phase("destroy"):
        destroyed = est["destroy"](_budget_s(ctx, _ROUND_DEADLINE_S))
        if destroyed != 0 and _budget_spent(ctx):
            raise TimeoutError(f"stack {est['stack']} reaching DELETE_COMPLETE: the run budget ended "
                               "first; not graded")
        assert destroyed == 0, (
            "stack deletion did not reach DELETE_COMPLETE")
        code, message = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert message == want, f"the deleted stack's describe says {message!r}, expected {want!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(ctx, cluster: str) -> tuple[dict, tuple]:
    """Run the _Trajectory reads and return (what they found, the ops fired)."""
    rs = ctx.client("redshift")
    cw = ctx.client("cloudwatch")
    fired: list[tuple[str, str]] = []

    def op(service, name):
        if (service, name) not in fired:
            fired.append((service, name))

    op("redshift", "DescribeClusters")
    c = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]
    dims = {"ClusterIdentifier": cluster, "NodeID": "Leader"}
    found = []
    for names in _Trajectory.LOOKUPS:
        op("cloudwatch", "DescribeAlarmsForMetric")
        hits = cw.describe_alarms_for_metric(
            Namespace="AWS/Redshift", MetricName="HealthStatus",
            Dimensions=[{"Name": n, "Value": dims[n]} for n in names])["MetricAlarms"]
        assert len(hits) == 1, f"the lookup on {names!r} should find one alarm, got {hits!r}"
        found.append({k: hits[0][k] for k in ("AlarmName", "StateValue", "ComparisonOperator",
                                               "Threshold")})
    all_alarm, leader = found
    healthy = 1.0  # what an available cluster reports for HealthStatus
    breaches = {"GreaterThanThreshold": healthy > all_alarm["Threshold"],
                "LessThanThreshold": healthy < all_alarm["Threshold"]}
    root = None
    if all_alarm["StateValue"] == "ALARM" and c["ClusterStatus"] == "available" \
            and breaches.get(all_alarm["ComparisonOperator"]):
        fix = next(o for o, b in breaches.items() if not b)
        root = {"alarm": all_alarm["AlarmName"], "operator": all_alarm["ComparisonOperator"],
                "fix": fix}
    return ({"status": c["ClusterStatus"], "availability": c.get("ClusterAvailabilityStatus"),
             "nodes": c["NumberOfNodes"],
             "roles": [n.get("NodeRole") for n in c.get("ClusterNodes") or []],
             "all": all_alarm, "leader": leader, "root_cause": root}, tuple(fired))


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Tags a failure with its phase: an AssertionError stays one, anything else keeps its text."""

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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=5.0, description="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _cloudformation_unavailable(ctx) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001 - only "does not answer at all" counts
        return True
    return False


def _node_type(rs) -> str:
    offered, marker = set(), None
    while True:
        resp = rs.describe_orderable_cluster_options(**({"Marker": marker} if marker else {}))
        offered |= {o["NodeType"] for o in resp["OrderableClusterOptions"]
                    if o.get("ClusterType") == "single-node"}
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((t for t in _NODE_TYPES if t in offered), None)
    assert chosen, f"none of {_NODE_TYPES!r} is orderable single-node here; offered {sorted(offered)!r}"
    return chosen


def _cluster(rs, cluster: str) -> dict:
    found = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"]
    assert len(found) == 1, f"{cluster!r} should describe exactly once, got {found!r}"
    return found[0]


def _alarm(cw, name: str) -> dict:
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"alarm {name!r} should be described exactly once, got {found!r}"
    return found[0]


def _estate_snapshot(rs, cw, cluster: str, out: dict) -> dict:
    """What a read-only diagnosis must leave untouched: each alarm's configuration and state, and the
    cluster's status and configuration."""
    snap = {}
    for key in ("GlobalHealthAllAlarmName", "GlobalHealthLeaderAlarmName"):
        a = _alarm(cw, out[key])
        snap[key] = (a["StateValue"], a["ComparisonOperator"], a["Threshold"], a["Period"],
                     str(a["AlarmConfigurationUpdatedTimestamp"]))
    c = _cluster(rs, cluster)
    snap["cluster"] = (c["ClusterStatus"], c["NumberOfNodes"], c["NodeType"],
                       json.dumps(c["ClusterParameterGroups"], sort_keys=True),
                       c.get("PendingModifiedValues") or {})
    return snap


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx, tok: str, node_type: str) -> dict:
    """Apply the template, registering the delete before the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = tok
    state = {"deleted": None}

    def _delete(timeout_s: float = _ROUND_DEADLINE_S) -> int:
        """Delete the stack; once it is gone, later calls return 0 without deleting again."""
        if state["deleted"] == 0:
            return 0
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=timeout_s, interval_s=_POLL_S, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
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

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    params = {"Token": tok, "NodeType": node_type, "MasterUserPassword": "TestPassw0rd123",
              "AllAlarmPeriod": str(_ALL_PERIOD_S), "LeaderAlarmPeriod": str(_LEADER_PERIOD_S)}
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
                     Tags=[{"Key": "sim2real", "Value": "troubleshooting-multiservice"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                                   "ROLLBACK_FAILED", "GONE"),
                   timeout_s=_budget_s(ctx, _ROUND_DEADLINE_S), interval_s=_POLL_S, ctx=ctx,
                   description=f"stack {stack} reaching a terminal state")
    if status != "CREATE_COMPLETE":
        events = cfn.describe_stack_events(StackName=stack)["StackEvents"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in events
                  if e["ResourceStatus"].endswith("FAILED")][:5]
        raise AssertionError(f"stack {stack} reached {status!r}; failed resources {failed!r}")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
