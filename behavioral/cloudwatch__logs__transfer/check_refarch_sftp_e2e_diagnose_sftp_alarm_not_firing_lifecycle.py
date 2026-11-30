"""refarch-sftp-e2e-diagnose-sftp-alarm-not-firing-lifecycle."""

from __future__ import annotations

import contextlib
import datetime
import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sftp-e2e-diagnose-sftp-alarm-not-firing-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the scenario gate tells this shape from the shipped
#: checks whose GROUP merely contains `lifecycle`; the leading `deploy` token is what makes the gate
#: require the `deployments/` sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT services. `cloudformation` and `iam` are exercised as infrastructure OF the
#: replay — the deploy front end and the server's logging role.
SERVICES = ["cloudwatch", "logs", "transfer"]

#: The four phases this task HAS. `setup` is omitted because scan.json reports setup_scripts: [] and
#: the carved estate needs no seeding this task consumes; `pre_invoke` and `post_invoke` are omitted
#: because the task ships neither hook and is read-only, with no mutation to restore. Recorded in the
#: report's lifecycle.phases_omitted.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-sftp-alarm" / "template.json"

#: Measured on real AWS: a PUBLIC Transfer server reaches ONLINE in ~141 s, so the stack create is
#: dominated by it, and an alarm evaluation lands ~90 s after the datapoint it reads. Declared > 300 s,
#: which is also what lifts this suite's re-validation wrapper to 1800 s.
_STACK_DEADLINE_S = 900.0
_ALARM_STATE_DEADLINE_S = 420.0


# timing:real-time — metric: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:negative-delivery", "concern:e2e", "concern:deploy", "plane:data", "dp:api", "timing:real-time")
def run(ctx) -> None:
    """Diagnoses why an SftpErrors alarm cannot fire: its metric filter reads one log group, but the
    server's legacy loggingRole sends logs to a different, service-managed group — so the alarm
    settles OK with no data, and feeding that group the missing input fires it with no one notified.
    """
    trajectory = _Trajectory
    stream = "sim2real-refarch-sftp-user-session"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["server"] and est["group"] and est["alarm"], (
            f"the stack produced incomplete outputs: {est!r}"
        )
        # MEASURED, and the reason the ServerId output uses Fn::GetAtt rather than Ref: `Ref` on an
        # AWS::Transfer::Server returns the server's ARN, so the natural spelling yields a value
        # DescribeServer rejects with a ValidationException on the serverId pattern — and it also
        # produces a nonsense `/aws/transfer/<arn>` log-group name in the teardown.
        assert est["server"].startswith("s-") and len(est["server"]) == 19, (
            f"the stack's ServerId output is {est['server']!r}, which is not a server id — the "
            f"declared form is 's-' followed by 17 hex characters"
        )
        # The estate must be the one the scenario DESCRIBES, not merely one that deployed.
        group = _log_group(ctx, est["group"])
        assert group["retentionInDays"] == trajectory.DECLARED["retention_days"], (
            f"the declared log group reports retention {group.get('retentionInDays')!r}, not the "
            f"declared {trajectory.DECLARED['retention_days']!r}"
        )
        assert group["metricFilterCount"] == 1, (
            f"the declared log group reports {group['metricFilterCount']!r} metric filters, "
            f"expected exactly 1 — the count is CloudWatch Logs' own view of the wiring and it must "
            f"agree with DescribeMetricFilters"
        )

    with j.phase("solve"):
        ctx.on_cleanup(lambda: _reap_log_group(
            ctx, trajectory.service_managed_log_group(est["server"])))  # net for phase 3
        ctx.on_cleanup(lambda: _drop_stream(ctx, est["group"], stream))  # net for phase 3
        got = _solve(ctx, est, trajectory, stream)

        # The declared op sequence is GRADED, not passed around.
        assert got["fired"] == trajectory.OPS, (
            f"the replay fired {got['fired']!r}, but the declared sequence is {trajectory.OPS!r}"
        )

        # 1. the alarm watches a custom metric, on the terms the scenario declares
        alarm = got["alarm"]
        assert alarm["MetricName"] == trajectory.DECLARED["metric_name"], (
            f"the alarm watches {alarm['MetricName']!r}, not the declared "
            f"{trajectory.DECLARED['metric_name']!r}"
        )
        assert (alarm["Statistic"], alarm["Threshold"], alarm["ComparisonOperator"],
                alarm["TreatMissingData"]) == (
            trajectory.DECLARED["statistic"], trajectory.DECLARED["threshold"],
            trajectory.DECLARED["comparison"], trajectory.DECLARED["treat_missing_data"]), (
            f"the alarm triggers on {alarm['Statistic']!r} {alarm['ComparisonOperator']!r} "
            f"{alarm['Threshold']!r} with TreatMissingData={alarm['TreatMissingData']!r}, which is "
            f"not what the scenario declares: {trajectory.DECLARED!r}"
        )

        # 2. that metric is produced by a filter on ONE named log group
        assert len(got["filters"]) == 1, (
            f"the reverse lookup from the alarm's metric found {len(got['filters'])} metric "
            f"filters, expected exactly 1: {got['filters']!r}. Without exactly one, 'the log group "
            f"the alarm depends on' is not a well-defined thing"
        )
        assert got["filters"][0]["filterPattern"] == trajectory.DECLARED["filter_pattern"], (
            f"the filter's pattern is {got['filters'][0]['filterPattern']!r}, not the declared "
            f"literal {trajectory.DECLARED['filter_pattern']!r}"
        )
        assert got["filters"][0]["logGroupName"] == est["group"], (
            f"the filter reads {got['filters'][0]['logGroupName']!r}, not the stack's declared "
            f"group {est['group']!r}"
        )

        # 3. the server writes SOMEWHERE ELSE. This is the derivation, computed rather than quoted.
        assert got["server"].get("LoggingRole") == est["logging_role"], (
            f"the server reports LoggingRole {got['server'].get('LoggingRole')!r}, not the stack's "
            f"{est['logging_role']!r}"
        )
        assert "StructuredLogDestinations" not in got["server"], (
            f"the server reports StructuredLogDestinations "
            f"{got['server']['StructuredLogDestinations']!r}; the stack's server declares only the "
            f"legacy loggingRole, and it is the ABSENCE of this field that sends its logs to the "
            f"service-managed group"
        )
        service_group = trajectory.service_managed_log_group(est["server"])
        assert service_group != est["group"], (
            f"the service-managed group derived from the server id is {service_group!r}, which "
            f"equals the declared group {est['group']!r} — with the two names identical there is no "
            f"break to diagnose, so this is the assertion the whole task rests on"
        )

        # 4. and the declared group is therefore empty, with the emptiness attributable
        assert got["streams_before"] == [], (
            f"the declared group already holds log streams {got['streams_before']!r} before the "
            f"replay wrote anything; the fault is that it receives NOTHING, and a "
            f"pre-populated group would make every later assertion unattributable"
        )
        assert got["state_before"] == "OK", (
            f"the alarm's settled state over a metric with no datapoints is "
            f"{got['state_before']!r}, expected OK. The alarm does not stay in "
            f"INSUFFICIENT_DATA: real AWS EVALUATES the "
            f"missing data under notBreaching and reports a healthy alarm, so the estate looks "
            f"green while nothing has ever been measured"
        )
        assert got["transitions_before"] == ["Alarm updated from INSUFFICIENT_DATA to OK"], (
            f"before the replay wrote anything the alarm recorded "
            f"{got['transitions_before']!r}; exactly one transition, out of INSUFFICIENT_DATA and "
            f"into OK, must have happened — and it happened with no datapoint to evaluate"
        )

        # 5. THE COUNTERFACTUAL, and the control that makes step 4's emptiness a finding: supply the
        #    one missing input and the alarm fires. Everything above is satisfiable by an emulator
        #    that implements no evaluator at all; this is not.
        assert got["metric_sum"] == 1.0, (
            f"one ERROR line into the declared group produced a metric sum of "
            f"{got['metric_sum']!r}, expected 1.0 — the filter's metricValue is 1 per match"
        )
        assert got["state_after"] == "ALARM", (
            f"after the metric reached the threshold the alarm is {got['state_after']!r}, expected "
            f"ALARM. This is the answer to 'what does it actually take': data in THIS group, which "
            f"the server never sends"
        )
        assert got["transitions"] == ["Alarm updated from INSUFFICIENT_DATA to OK",
                                      "Alarm updated from OK to ALARM"], (
            f"the alarm recorded {got['transitions']!r}; the settle to OK and then exactly one "
            f"evaluated transition into ALARM must follow the backfill, counted from the history "
            f"rather than inferred from the state"
        )

        # 6. and nobody is notified, asserted where that is observable
        assert alarm["AlarmActions"] == [], (
            f"the deployed alarm has actions attached ({alarm['AlarmActions']!r}); nobody "
            f"is notified, so it must have none"
        )
        assert got["actions"] == [], (
            f"the alarm recorded {len(got['actions'])} action item(s) on a transition that "
            f"demonstrably happened: {got['actions']!r}. An Action history entry means a "
            f"notification was handed to a target, and there is no target"
        )

    with j.phase("cleanup"):
        # The log stream the replay wrote is NOT a stack resource, so nothing else removes it.
        assert _drop_stream(ctx, est["group"], stream) is True, (
            f"cleanup did not delete the log stream {stream!r} it created"
        )
        assert _streams(ctx, est["group"]) == [], (
            f"the declared group still lists streams after cleanup: "
            f"{_streams(ctx, est['group'])!r} — a delete that leaves the stream listed is the "
            f"tombstone bug this phase exists to catch"
        )
        # AWS Transfer Family creates /aws/transfer/<server-id> outside CloudFormation, on its first
        # session, so a stack delete never removes it. Bounded reap, then assert it is gone WHILE the
        # stack's own declared group is still there — which is what distinguishes a converged reap
        # from a target that deletes log groups it was not asked about.
        service_group = trajectory.service_managed_log_group(est["server"])
        assert _reap_log_group(ctx, service_group) is True, (
            f"the service-managed group {service_group!r} kept reappearing after delete_log_group"
        )
        assert _log_group_present(ctx, est["group"]) is True, (
            f"the stack's declared group {est['group']!r} disappeared while reaping "
            f"{service_group!r} — the reap must be scoped to the group it names"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, and with the stack NAME: passing the
        # StackId ARN makes this call SUCCEED after DELETE_COMPLETE, returning every resource as
        # DELETE_COMPLETE, so the assertion would fail against correct AWS.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation reports {got!r} for the deleted stack {est['stack']!r} — the delete "
            f"did not release it"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== the replay =============================================================================
def _solve(ctx, est: dict, traj, stream: str) -> dict:
    """Derive why the alarm cannot fire, then supply the missing input. Nothing is asserted here."""
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    tr = ctx.client("transfer")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudwatch", "DescribeAlarms")
    alarm = _alarm(ctx, est["alarm"])

    op("logs", "DescribeMetricFilters")
    filters: list[dict] = []
    for page in logs.get_paginator("describe_metric_filters").paginate(
            metricName=alarm["MetricName"], metricNamespace=alarm["Namespace"]):
        filters.extend(page.get("metricFilters") or [])

    op("transfer", "DescribeServer")
    server = tr.describe_server(ServerId=est["server"])["Server"]

    op("logs", "DescribeLogStreams")
    streams_before = _streams(ctx, est["group"])

    # MEASURED: an alarm under
    # TreatMissingData=notBreaching does not "stay in INSUFFICIENT_DATA" — its first evaluation
    # resolves the missing data and moves it to OK, ~90 s after creation and with no datapoint ever
    # published. Polled rather than read once, so the claim is the settled state and not a race
    # against how long the stack took to deploy.
    settled = _poll(lambda: _alarm(ctx, est["alarm"]), lambda a: a["StateValue"] == "OK",
                    timeout_s=_ALARM_STATE_DEADLINE_S, interval_s=10.0,
                    description=f"alarm {est['alarm']} settled with no datapoints")
    op("cloudwatch", "DescribeAlarmHistory")
    transitions_before = _history(ctx, est["alarm"], "StateUpdate")

    # The counterfactual: one line into the group the filter reads.
    op("logs", "PutLogEvents")
    logs.create_log_stream(logGroupName=est["group"], logStreamName=stream)
    logs.put_log_events(
        logGroupName=est["group"], logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": traj.LOG_LINES["matching"]}])

    op("cloudwatch", "GetMetricStatistics")
    metric = _poll(lambda: _metric(ctx, alarm["Namespace"], alarm["MetricName"]),
                   lambda m: m["sum"] >= 1.0, timeout_s=180.0, interval_s=5.0,
                   description="the ERROR line incremented the alarm's metric")
    after = _poll(lambda: _alarm(ctx, est["alarm"]),
                  lambda a: a["StateValue"] == "ALARM",
                  timeout_s=_ALARM_STATE_DEADLINE_S, interval_s=10.0,
                  description=f"alarm {est['alarm']} evaluated to ALARM")

    return {
        "fired": tuple(fired),
        "alarm": alarm,
        "filters": filters,
        "server": server,
        "streams_before": streams_before,
        "state_before": settled["StateValue"],
        "reason_before": settled.get("StateReason", ""),
        "transitions_before": transitions_before,
        "metric_sum": metric["sum"],
        "state_after": after["StateValue"],
        "transitions": _history(ctx, est["alarm"], "StateUpdate"),
        "actions": _history(ctx, est["alarm"], "Action"),
    }


def _alarm(ctx, name: str) -> dict:
    """The one alarm, paginated: the account is shared and page one is not the answer."""
    for page in ctx.client("cloudwatch").get_paginator("describe_alarms").paginate(
            AlarmNames=[name]):
        for item in page.get("MetricAlarms") or []:
            if item["AlarmName"] == name:
                return item
    raise AssertionError(f"alarm {name!r} is not reported by DescribeAlarms at all")


def _history(ctx, name: str, item_type: str) -> list[str]:
    """The alarm's recorded items of one type, oldest first. COUNTED, never assumed."""
    items: list[dict] = []
    pages = ctx.client("cloudwatch").get_paginator("describe_alarm_history").paginate(
        AlarmName=name, HistoryItemType=item_type)
    for page in pages:
        items.extend(page.get("AlarmHistoryItems") or [])
    items.sort(key=lambda i: i["Timestamp"])
    return [i["HistorySummary"] for i in items]


def _metric(ctx, namespace: str, metric_name: str) -> dict:
    """The metric's aggregate over the window. Never gates on the metric CATALOGUE, which lags."""
    now = datetime.datetime.now(datetime.timezone.utc)
    resp = ctx.client("cloudwatch").get_metric_statistics(
        Namespace=namespace, MetricName=metric_name,
        StartTime=now - datetime.timedelta(minutes=15), EndTime=now + datetime.timedelta(minutes=5),
        Period=60, Statistics=["Sum", "SampleCount"])
    return {"sum": sum(p["Sum"] for p in resp["Datapoints"]),
            "samples": sum(p["SampleCount"] for p in resp["Datapoints"]),
            "points": resp["Datapoints"]}


def _streams(ctx, group: str) -> list[str]:
    """Paginated: a group's stream list is unbounded and page one is not the answer."""
    names: list[str] = []
    pages = ctx.client("logs").get_paginator("describe_log_streams").paginate(logGroupName=group)
    for page in pages:
        names.extend(s["logStreamName"] for s in page.get("logStreams") or [])
    return sorted(names)


def _drop_stream(ctx, group: str, stream: str) -> bool:
    """Delete the replay's log stream. True on success or an already-absent stream; raises otherwise."""
    _swallow(lambda: ctx.client("logs").delete_log_stream(
        logGroupName=group, logStreamName=stream), absent=("ResourceNotFoundException",))
    return True


def _log_group(ctx, name: str) -> dict:
    found = [g for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=name) for g in page.get("logGroups") or []
        if g["logGroupName"] == name]
    assert len(found) == 1, f"DescribeLogGroups returned {len(found)} groups named {name!r}"
    return found[0]


def _log_group_present(ctx, name: str) -> bool:
    groups = ctx.client("logs").describe_log_groups(
        logGroupNamePrefix=name).get("logGroups") or []
    return any(g.get("logGroupName") == name for g in groups)


def _reap_log_group(ctx, name: str, *, rounds: int = 3, window_s: float = 15.0) -> bool:
    """Delete a log group until it stays gone. True once a window passes with no reappearance.

    A service-managed group can be recreated by a buffered flush from a session that already ended,
    exactly as a Lambda log group can, so one delete is a round rather than a teardown. Bounded, so a
    target that recreates it forever reports a leak instead of hanging.
    """
    for _ in range(rounds):
        _swallow(lambda: ctx.client("logs").delete_log_group(logGroupName=name),
                absent=("ResourceNotFoundException",))
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            if _log_group_present(ctx, name):
                back = True
                break
            time.sleep(4.0)
        if not back:
            return True
    raise AssertionError(f"log group {name} kept reappearing after {rounds} deletes")


# ===== the declared op sequence ===============================================================
class _Trajectory:
    """The fixed read-then-write sequence that answers why the alarm cannot fire and whether anyone
    is notified: these operations, in this order, are sufficient and nothing outside them is needed.
    """

    #: First occurrence, in order. The read-only prefix is the diagnosis; the write suffix is
    #: the COUNTERFACTUAL the question demands — "what does it actually take" is not answerable by
    #: reading configuration, only by feeding the log group the alarm watches and observing the alarm.
    OPS = (
        ("cloudwatch", "DescribeAlarms"),
        ("logs", "DescribeMetricFilters"),
        ("transfer", "DescribeServer"),
        ("logs", "DescribeLogStreams"),
        ("cloudwatch", "DescribeAlarmHistory"),
        ("logs", "PutLogEvents"),
        ("cloudwatch", "GetMetricStatistics"),
    )

    #: The stack's own values, kept here so the check can assert the DEPLOYED estate matches
    #: what the scenario describes rather than asserting whatever it happens to read back.
    DECLARED = {
        "metric_name": "SftpErrors",
        "statistic": "Sum",
        "threshold": 1.0,
        "comparison": "GreaterThanOrEqualToThreshold",
        "treat_missing_data": "notBreaching",
        "filter_pattern": "ERROR",
        "metric_value": "1",
        "retention_days": 30,
    }

    #: The service-managed group AWS Transfer Family writes to when a server carries a legacy
    #: `loggingRole` and no `structuredLogDestinations`. This is the derivation the whole task turns
    #: on, so it is spelled as a FUNCTION of the server id rather than frozen as a string.
    @staticmethod
    def service_managed_log_group(server_id: str) -> str:
        return f"/aws/transfer/{server_id}"

    #: The line the metric filter is meant to count, and one it must not.
    LOG_LINES = {
        "matching": "2026-09-13T00:00:00Z ERROR Transfer failed for user sftp-user: connection reset",
        "nonmatching": "2026-09-13T00:00:01Z INFO Transfer completed for user sftp-user: 4 files",
    }


# ===== shared helpers ==========================================================================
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
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _swallow(fn, *, absent: tuple[str, ...] = ()) -> None:
    """Run a teardown step. Returns on success or an already-absent target; raises otherwise."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in absent:
            raise


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-refarch-sftp-e2e-")
    group = "/aws/transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    alarm = ctx.unique_name("sim2real-refarch-sftp-alarm-")
    # Account-and-region scoped shared state, so it is tokenised: two runs publishing SftpErrors
    # into the literal `SFTP/Transfer` would read each other's datapoints as their own.
    namespace = "SFTP/Transfer/" + ctx.unique_name("sim2real-refarch-sftp-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below still resolves as a real destroy."""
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
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: killed mid-apply, the stack would strand
    cfn.create_stack(
        StackName=stack, TemplateBody=TEMPLATE.read_text(),
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[{"ParameterKey": "LogGroupName", "ParameterValue": group},
                    {"ParameterKey": "AlarmName", "ParameterValue": alarm},
                    {"ParameterKey": "MetricNamespace", "ParameterValue": namespace}],
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    # Poll for ANY terminal state, then assert success: waiting only for CREATE_COMPLETE means a
    # rollback spins for the whole budget and reports a timeout instead of the status explaining it.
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
    return {"stack": stack, "server": outs.get("ServerId", ""),
            "group": outs.get("LogGroupName", ""), "alarm": outs.get("AlarmName", ""),
            "namespace": outs.get("MetricNamespace", ""),
            "logging_role": outs.get("LoggingRoleArn", ""), "destroy": _delete}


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
