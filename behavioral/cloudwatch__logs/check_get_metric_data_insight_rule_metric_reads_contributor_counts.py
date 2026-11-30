"""get-metric-data-insight-rule-metric-reads-contributor-counts."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-insight-rule-metric-reads-contributor-counts"
GROUP = "contributor-insights"
SERVICES = ['cloudwatch', 'logs']

_POLL_DEADLINE_S = 45.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:e2e", "concern:metrics", "dp:api", "plane:data", "resource:account-singleton:cloudwatch-insight-rule-quota")
def run(ctx) -> None:
    """INSIGHT_RULE_METRIC in GetMetricData returns a Contributor Insights rule's UniqueContributors series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    group = ctx.unique_name("/sim2real/irm-")
    rule = ctx.unique_name("sim2real-irm-")
    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(lambda g=group: _teardown(lambda: logs.delete_log_group(logGroupName=g),
                                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="access")
    cw.put_insight_rule(RuleName=rule, RuleState="ENABLED", RuleDefinition=json.dumps({
        "Schema": {"Name": "CloudWatchLogRule", "Version": 1}, "LogGroupNames": [group],
        "LogFormat": "JSON", "Contribution": {"Keys": ["$.ip"], "Filters": []},
        "AggregateOn": "Count"}))
    ctx.on_cleanup(lambda r=rule: _delete_rule(cw, r))
    now_ms = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="access", logEvents=[
        {"timestamp": now_ms + i, "message": json.dumps({"ip": ip})}
        for i, ip in enumerate(["10.0.0.1", "10.0.0.1", "10.0.0.2"])
    ])
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=5)
    query = [{"Id": "u", "Expression": f"INSIGHT_RULE_METRIC('{rule}', 'UniqueContributors')", "Period": 60}]

    def fetch():
        res = cw.get_metric_data(MetricDataQueries=query, StartTime=start,
                                 EndTime=start + timedelta(minutes=10))["MetricDataResults"]
        return res[0]["Values"]

    values = _poll(fetch, lambda v: 2.0 in v, description="two unique contributors in the rule's series")
    assert max(values) == 2.0, f"two distinct ips contributed, so no minute may exceed 2, got {values!r}"


def _delete_rule(cw, rule):
    """DeleteInsightRules reports a rule it could not delete in Failures of a 200 response; raise
    on any failure except one saying the rule is already gone."""
    failures = cw.delete_insight_rules(RuleNames=[rule]).get("Failures", [])
    real = [f for f in failures
            if "NotFound" not in (f.get("ExceptionType") or "") + (f.get("FailureCode") or "")]
    if real:
        raise RuntimeError(f"insight rule {rule!r} was not deleted: {real!r}")


def _teardown(fn, *not_found):
    """Run a delete; return quietly only when the resource is already gone, else raise."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
