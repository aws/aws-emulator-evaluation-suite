"""insight-rule-log-group-name-prefix-wildcard-matches-groups."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "insight-rule-log-group-name-prefix-wildcard-matches-groups"
GROUP = "contributor-insights"
SERVICES = ['cloudwatch', 'logs']

_POLL_DEADLINE_S = 45.0  # a ceiling for a poll to FAIL at; never asserted as a latency


@tags("axis:happy-path", "cap:c2", "concern:e2e", "concern:metrics", "dp:api", "plane:data", "resource:account-singleton:cloudwatch-insight-rule-quota")
def run(ctx) -> None:
    """A Contributor Insights rule whose LogGroupNames entry ends in * evaluates every group with that prefix.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/ContributorInsights-RuleSyntax.html
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    prefix = ctx.unique_name("/sim2real/ciwild-")
    groups = [prefix + "-blue", prefix + "-green"]
    for g in groups:
        logs.create_log_group(logGroupName=g)
        ctx.on_cleanup(lambda g=g: _teardown(lambda: logs.delete_log_group(logGroupName=g),
                                             "ResourceNotFoundException"))
        logs.create_log_stream(logGroupName=g, logStreamName="access")
    rules = {"exact": ctx.unique_name("sim2real-ciexact-"), "wild": ctx.unique_name("sim2real-ciwild-")}
    names = {"exact": groups, "wild": [prefix + "*"]}
    for kind, rule in rules.items():
        cw.put_insight_rule(RuleName=rule, RuleState="ENABLED", RuleDefinition=json.dumps({
            "Schema": {"Name": "CloudWatchLogRule", "Version": 1}, "LogGroupNames": names[kind],
            "LogFormat": "JSON", "Contribution": {"Keys": ["$.ip"], "Filters": []},
            "AggregateOn": "Count"}))
        ctx.on_cleanup(lambda r=rule: _delete_rule(cw, r))
    now_ms = int(time.time() * 1000)
    for g, ips in zip(groups, (["10.0.0.1", "10.0.0.1"], ["10.0.0.2"])):
        logs.put_log_events(logGroupName=g, logStreamName="access", logEvents=[
            {"timestamp": now_ms + i, "message": json.dumps({"ip": ip})} for i, ip in enumerate(ips)])

    def report(rule):
        end = datetime.now(timezone.utc) + timedelta(minutes=1)
        r = cw.get_insight_rule_report(RuleName=rule, StartTime=end - timedelta(minutes=10), EndTime=end,
                                       Period=60)
        return r.get("AggregateValue"), sorted((c["Keys"][0], c["ApproximateAggregateValue"])
                                               for c in r["Contributors"])

    want = (3.0, [("10.0.0.1", 2.0), ("10.0.0.2", 1.0)])
    exact = _poll(lambda: report(rules["exact"]), lambda r: r == want,
                  description="the explicitly listed groups' three events counted")
    wild = _poll(lambda: report(rules["wild"]), lambda r: r == want,
                 description="the wildcard-matched groups' three events counted")
    assert wild == want, f"the wildcard rule must see both groups like the explicit one, got {wild!r}"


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
