"""e2e-check-vpc-flow-log-destinations-lifecycle."""

from __future__ import annotations

import contextlib
import json
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-check-vpc-flow-log-destinations-lifecycle"

#: `e2e` + `lifecycle` is how the check lint recognises the whole-task replay; the leading `deploy` is what
#: makes the check lint require the deployments/ sibling and the destroy-before-apply ordering.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. cloudformation is the deploy front-end, infrastructure of the replay.
SERVICES = ["ec2", "logs", "s3"]

#: FOUR phases: no setup phase, since the stack needs no pre-seeded state before solve.
PHASES = ("deploy", "solve", "cleanup", "destroy")

#: The longest single wait (stack create/delete). Declared > 300 s so the derived suite budget lifts
#: to 1800 s; it is a ceiling to FAIL at, never an asserted latency.
_ROUND_DEADLINE_S = 600

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "flow-log-estate" / "template.json"


class _Trajectory:
    """The frozen read trajectory: the equivalent SDK operations, in first-issue order.

    The log-group read is scoped to the stack's own name prefix, since the account may hold
    unrelated groups; the `NAME_TOKEN` selection the solve applies is kept, client side.
    """

    OPS = (
        ("ec2", "DescribeFlowLogs"),
        ("logs", "DescribeLogGroups"),
        ("logs", "DescribeLogStreams"),
    )
    #: The equivalent CLI argv this trajectory stands in for; never executed.
    UPSTREAM_ARGV = (
        ("aws", "ec2", "describe-flow-logs", "--filter", "Name=resource-id,Values=$VPC_ID",
         "--query", "FlowLogs[].[FlowLogId,LogDestinationType,LogDestination,"
         "MaxAggregationInterval,FlowLogStatus,TrafficType]"),
        ("aws", "logs", "describe-log-groups", "--query",
         "logGroups[?contains(logGroupName,'VpcFlowLog')].[logGroupName,retentionInDays]"),
        ("aws", "logs", "describe-log-streams", "--log-group-name", "<each matching group>"),
    )
    NAME_TOKEN = "VpcFlowLog"


@tags("axis:happy-path", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys a VPC with one S3-destined flow log and two empty flow-log-named log groups, replays
    a frozen read trajectory that derives the flow log's destination/interval/traffic and the
    groups' retention and stream counts, then destroys the stack and confirms its resources are gone.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        out = est["outputs"]
        want_keys = ["FlowLogId", "LogGroup1", "LogGroup2", "VpcFlowLogsBucketName", "VpcId"]
        assert sorted(out) == want_keys, f"stack outputs are {sorted(out)!r}, expected {want_keys!r}"
        vpc = ec2.describe_vpcs(VpcIds=[out["VpcId"]])["Vpcs"]
        assert [v["CidrBlock"] for v in vpc] == ["10.2.0.0/16"], f"the stack's VPC is {vpc!r}"
        loc = s3.get_bucket_location(Bucket=out["VpcFlowLogsBucketName"]).get("LocationConstraint")
        assert (loc or "us-east-1") == ctx.region, f"bucket is in {loc!r}, expected {ctx.region!r}"

    with j.phase("solve"):
        verdict, fired = _solve(ctx, out["VpcId"], est["stack"])
        # The sequence below is itself asserted: it was sufficient to derive every value below, and
        # nothing outside it fired.
        assert fired == _Trajectory.OPS, (
            f"the read fired {fired!r}, the asserted sequence is {_Trajectory.OPS!r}"
        )
        want = {
            "flow_logs": [out["FlowLogId"]],
            "destination_type": "s3",
            "bucket": out["VpcFlowLogsBucketName"],
            "interval_s": 600,
            "status": "ACTIVE",
            "traffic": "ALL",
            "cwl_flow_logs": 0,
            "named_groups": sorted([out["LogGroup1"], out["LogGroup2"]]),
            "streams": 0,
        }
        assert verdict == want, f"the solve derived {verdict!r}, the estate implies {want!r}"
        groups = [g for g in _log_groups(ctx, est["stack"])
                  if _Trajectory.NAME_TOKEN in g["logGroupName"]]
        held = sorted((g["logGroupName"], g.get("retentionInDays")) for g in groups)
        assert held == [(n, 731) for n in want["named_groups"]], (
            f"the flow-log-named groups hold (name, retention) {held!r}"
        )
        sids = _poll(
            lambda: sorted(st.get("Sid", "") for st in json.loads(s3.get_bucket_policy(
                Bucket=out["VpcFlowLogsBucketName"])["Policy"]).get("Statement", [])),
            lambda got: len(got) >= 3,
            description="the bucket policy carries the merged delivery grants")
        assert "DenyInsecureTransport" in sids and len(sids) == 3, (
            f"the bucket policy carries sids {sids!r}: the stack's SSL deny plus the two delivery "
            f"grants CreateFlowLogs merges in are expected"
        )

    with j.phase("cleanup"):
        # COSMETIC here, and said so: the VPC has no network interface, so the flow log has nothing
        # to deliver and the bucket is empty unless something else wrote to it. This stands in for
        # a bucket-autodelete effect; were records delivered, destroy would DELETE_FAIL without it.
        left = _empty(ctx, out["VpcFlowLogsBucketName"])
        assert left == 0, f"cleanup left {left!r} objects in {out['VpcFlowLogsBucketName']!r}"
        keys = s3.list_objects_v2(Bucket=out["VpcFlowLogsBucketName"]).get("KeyCount")
        assert keys == 0, f"the bucket still lists KeyCount={keys!r} after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, message = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"DescribeStackResources on the deleted stack {est['stack']!r} answered {message!r}"
        )
        gone = _poll(lambda: ec2.describe_flow_logs(FlowLogIds=[out["FlowLogId"]])["FlowLogs"],
                     lambda f: f == [], timeout_s=120.0,
                     description=f"flow log {out['FlowLogId']} no longer describes")
        assert gone == [], f"the stack's flow log still describes: {gone!r}"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers (self-contained) =====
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
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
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
    """(code, message) of the error fn() raises; a success fails the check -- for an ABSENCE."""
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
    """Apply the stack's template; register the delete BEFORE the create (S6); return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-fl-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_ROUND_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: calls the same delete; a failure propagates so it is recorded."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE on cleanup")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=float(_ROUND_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    # A net for the bucket: if destroy is reached with objects in it the delete fails, so empty it
    # first. Registered after the stack net, so LIFO runs it BEFORE the stack delete.
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    if outs.get("VpcFlowLogsBucketName"):
        ctx.on_cleanup(lambda b=outs["VpcFlowLogsBucketName"]: _empty(ctx, b))
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains (NoSuchBucket = 0)."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return s3.list_objects_v2(Bucket=bucket).get("KeyCount", 0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _log_groups(ctx, prefix: str) -> list[dict]:
    out: list[dict] = []
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix):
        out.extend(page.get("logGroups") or [])
    return out


def _solve(ctx, vpc: str, stack: str) -> tuple[dict, tuple]:
    """Replay the frozen read trajectory; return (the derived verdict, the ops it fired).

    Returned rather than asserted here so the comparison is a graded assertion in run(). The
    DERIVATION stays live: the bucket name is parsed out of the LogDestination ARN, the destination
    counts are computed over what DescribeFlowLogs returned, and the stream total is summed over
    what DescribeLogStreams returned -- nothing is read from the stack outputs.
    """
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "DescribeFlowLogs")
    flow_logs = []
    for page in ctx.client("ec2").get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "resource-id", "Values": [vpc]}]):
        flow_logs.extend(page.get("FlowLogs") or [])
    first = flow_logs[0] if flow_logs else {}

    op("logs", "DescribeLogGroups")
    named = sorted(g["logGroupName"] for g in _log_groups(ctx, stack)
                   if _Trajectory.NAME_TOKEN in g["logGroupName"])

    streams = 0
    for name in named:
        op("logs", "DescribeLogStreams")
        for page in ctx.client("logs").get_paginator("describe_log_streams").paginate(
                logGroupName=name):
            streams += len(page.get("logStreams") or [])

    verdict = {
        "flow_logs": sorted(f["FlowLogId"] for f in flow_logs),
        "destination_type": first.get("LogDestinationType"),
        "bucket": (first.get("LogDestination") or "").split(":::", 1)[-1].split("/", 1)[0],
        "interval_s": first.get("MaxAggregationInterval"),
        "status": first.get("FlowLogStatus"),
        "traffic": first.get("TrafficType"),
        "cwl_flow_logs": sum(1 for f in flow_logs
                             if f.get("LogDestinationType") == "cloud-watch-logs"),
        "named_groups": named,
        "streams": streams,
    }
    return verdict, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
