"""mstrx-e2e-find-metric-streams-excluding-namespace-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "mstrx-e2e-find-metric-streams-excluding-namespace-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation, Firehose, S3 and IAM are infrastructure only, not the subject.
SERVICES = ["cloudwatch"]

#: No setup phase: both metric streams are resources of the stack, so all state lands in `deploy`.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "mstrx-monitoring-streams" / "template.json"

#: A Firehose delivery stream takes 1-3 min to create and delete; the drain in
#: cleanup must outlast one 60 s Firehose buffer after the streams stop.
_STACK_DEADLINE_S = 900.0
_DRAIN_DEADLINE_S = 600.0
_QUIET_S = 90.0

#: The deployed exclude filter, verbatim from the Monitoring stack's CfnMetricStream.
_EXCLUDED = ["CPUUtilization", "NetworkIn", "NetworkOut", "DiskReadBytes", "DiskWriteBytes"]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CloudFormation MetricStream lands its exclude filter as GetMetricStream reports it, a
    ListMetricStreams + GetMetricStream walk derives the one exclude stream, stopping the streams
    quiesces the Firehose so its bucket drains, and destroy removes the stack and streams.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered first so it runs last, even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        cw = ctx.client("cloudwatch")
        excl = cw.get_metric_stream(Name=est["exclude"])
        incl = cw.get_metric_stream(Name=est["include"])
        assert excl.get("ExcludeFilters") == [{"Namespace": "AWS/EC2", "MetricNames": _EXCLUDED}], (
            f"CloudFormation must land the exclude filter with its names in template order; the API "
            f"reports {excl.get('ExcludeFilters')!r}"
        )
        assert excl.get("FirehoseArn") == est["firehose"], (
            f"the exclude stream must target the stack's Firehose {est['firehose']!r}; got "
            f"{excl.get('FirehoseArn')!r}"
        )
        assert "ExcludeFilters" not in incl and incl.get("IncludeFilters") == [
            {"Namespace": "AWS/EC2"}, {"Namespace": "AWS/Lambda"}], (
            f"the include stream must carry only its two include filters; got "
            f"Include={incl.get('IncludeFilters')!r} Exclude={incl.get('ExcludeFilters')!r}"
        )
        assert [excl.get("State"), incl.get("State")] == ["running", "running"], (
            f"both deployed streams must read running; got {excl.get('State')!r}, {incl.get('State')!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["token"])
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["walked"] == sorted([est["exclude"], est["include"]]), (
            f"the walk must visit exactly this stack's two streams; it visited {answer['walked']!r}"
        )
        assert answer["matched"] == [est["exclude"]], (
            f"exactly the exclude stream must be reported; the derivation selected {answer['matched']!r}"
        )
        assert (answer["namespace"], answer["metric_names"]) == ("AWS/EC2", _EXCLUDED), (
            f"the derived answer must be AWS/EC2 with {_EXCLUDED!r}; got "
            f"{answer['namespace']!r} {answer['metric_names']!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_FIELDS), (
            f"the walk produced fields {sorted(answer)!r}, the answer needs "
            f"{sorted(trajectory.ANSWER_FIELDS)!r}"
        )

    with j.phase("cleanup"):
        # The exclude stream exports every other namespace in the account into this bucket, and
        # the stack delete fails on a non-empty bucket unless the streams stop and it drains.
        cw.stop_metric_streams(Names=[est["exclude"], est["include"]])
        states = [cw.get_metric_stream(Name=n).get("State") for n in (est["exclude"], est["include"])]
        assert states == ["stopped", "stopped"], f"StopMetricStreams left the streams in {states!r}"
        drained = _drain(ctx, est["bucket"])
        assert drained >= 0, f"the bucket {est['bucket']!r} did not stay empty after the streams stopped"
        assert _count_objects(ctx, est["bucket"]) == 0, "the bucket still holds objects after cleanup"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        code, msg = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; "
            f"it answered {code!r}"
        )
        assert msg == f"Stack with id {est['stack']} does not exist", (
            f"DescribeStackResources on the deleted stack reads {msg!r}"
        )
        gone, gone_msg = _absent_error(
            lambda: ctx.client("cloudwatch").get_metric_stream(Name=est["exclude"]))
        assert gone == "ResourceNotFoundException", (
            f"the stack's exclude stream must be gone after destroy; GetMetricStream answered {gone!r}"
        )
        # GetMetricStream answers not-found with an empty message.
        assert gone_msg == "", f"GetMetricStream not-found message {gone_msg!r}, expected ''"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# The answer itself is derived at run time from the documents the API returns.
class _Trajectory:
    #: Operations in first-issue order.
    OPS = (
        ("cloudwatch", "ListMetricStreams"),
        ("cloudwatch", "GetMetricStream"),
    )

    #: The equivalent CLI invocations; not executed.
    UPSTREAM_ARGV = (
        ("aws", "cloudwatch", "list-metric-streams", "--region", "$REGION",
         "--query", "Entries[].Name", "--output", "text"),
        ("aws", "cloudwatch", "get-metric-stream", "--name", "$NAME", "--region", "$REGION",
         "--query", "ExcludeFilters[0].Namespace", "--output", "text"),
        ("aws", "cloudwatch", "get-metric-stream", "--name", "$NAME", "--region", "$REGION",
         "--query", "ExcludeFilters[0].MetricNames", "--output", "text"),
    )

    #: The fields of `_solve`'s answer dict.
    ANSWER_FIELDS = ("walked", "matched", "namespace", "metric_names")


def _solve(ctx, token: str) -> tuple[dict, tuple]:
    """Walk the streams and return (the derived answer, the ops it fired).

    The answer is restricted to this run's stack (its names carry `token`).
    """
    cw = ctx.client("cloudwatch")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudwatch", "ListMetricStreams")
    names: list[str] = []
    next_token = None
    while True:
        resp = cw.list_metric_streams(**({"NextToken": next_token} if next_token else {}))
        names += [e["Name"] for e in resp.get("Entries") or []]
        next_token = resp.get("NextToken")
        if not next_token:
            break
    walked = sorted(n for n in names if n.startswith(token))

    matched, namespace, metric_names = [], None, None
    for name in walked:
        op("cloudwatch", "GetMetricStream")
        filters = cw.get_metric_stream(Name=name).get("ExcludeFilters") or []
        if filters:
            matched.append(name)
            namespace = filters[0].get("Namespace")
            metric_names = filters[0].get("MetricNames")
    return {"walked": walked, "matched": matched, "namespace": namespace,
            "metric_names": metric_names}, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the single verdict a check records."""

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
    """(code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Create the stack, registering its delete BEFORE the create, and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    token = ctx.unique_name("sim2real-mstrx-lc-")
    stack = token
    bucket = f"{token}-dest"
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent by state. One retry after emptying the bucket covers a Firehose flush that
        lands between the drain and the bucket's delete."""
        if state["deleted"] is not None:
            return state["deleted"]
        for _attempt in range(2):
            cfn.delete_stack(StackName=stack)
            try:
                _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=_STACK_DEADLINE_S, interval_s=10.0, description=f"stack {stack} deleted")
            except AssertionError:
                state["deleted"] = 1
                return 1
            if _stack_status(ctx, stack) == "GONE":
                state["deleted"] = 0
                return 0
            print(f"  stack {stack} DELETE_FAILED; emptying {bucket} and retrying once", flush=True)
            _empty(ctx, bucket)
        state["deleted"] = 1
        return 1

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

    def _quiesce_net() -> None:
        """Stop the streams and empty the bucket before the stack delete runs (LIFO pops this first).

        StopMetricStreams no-ops on a name that was never created (it does not raise), so a stream
        the deploy phase failed to reach needs no guard here.
        """
        ctx.client("cloudwatch").stop_metric_streams(Names=[f"{token}-exclude", f"{token}-include95"])
        _empty(ctx, bucket)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_quiesce_net)
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[
            {"ParameterKey": "BucketName", "ParameterValue": bucket},
            {"ParameterKey": "DeliveryStreamName", "ParameterValue": f"{token}-fh"},
            {"ParameterKey": "ExcludeStreamName", "ParameterValue": f"{token}-exclude"},
            {"ParameterKey": "IncludeStreamName", "ParameterValue": f"{token}-include95"},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
    return {"stack": stack, "token": token, "bucket": outs.get("BucketName", ""),
            "firehose": outs.get("DeliveryStreamArn", ""), "exclude": outs.get("ExcludeStreamName", ""),
            "include": outs.get("IncludeStreamName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _count_objects(ctx, bucket: str) -> int:
    s3 = ctx.client("s3")
    return sum(len(p.get("Contents") or [])
               for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))


def _drain(ctx, bucket: str) -> int:
    """Empty the bucket every 2 s until it has stayed empty for _QUIET_S (longer than one 60 s
    Firehose buffer). Returns the objects removed, or -1 on timeout."""
    removed = 0
    deadline = time.monotonic() + _DRAIN_DEADLINE_S
    quiet_since = time.monotonic()
    while time.monotonic() < deadline:
        n = _empty(ctx, bucket)
        if n < 0:
            return -1
        removed += n
        if n:
            quiet_since = time.monotonic()
        elif time.monotonic() - quiet_since >= _QUIET_S:
            print(f"  drained {removed} object(s) from {bucket}", flush=True)
            return removed
        time.sleep(2)
    return -1


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return how many, or -1 on a real failure.

    NoSuchBucket is NOT a failure: this also runs from the net after the stack has been destroyed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    n = 0
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                n += len(objs)
        return n
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        print(f"could not empty {bucket}: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"could not empty {bucket}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return -1


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
