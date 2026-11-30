"""describe-alarms-action-prefix-filter-returns-only-alarms-notifying-that-target."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-alarms-action-prefix-filter-returns-only-alarms-notifying-that-target"
GROUP = "alarm-query"
SERVICES = ["cloudwatch", "sns"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAlarms(ActionPrefix) returns only the alarms whose actions start with that prefix:
    a full topic ARN selects its own alarm, a shared ARN prefix selects both, an alarm without actions never.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarms.html
    """
    cw = ctx.client("cloudwatch")
    sns = ctx.client("sns")
    base = ctx.unique_name("sim2real-flint-prod-")
    topics = {}
    for role in ("pager", "ticket"):
        arn = sns.create_topic(Name=f"{base}-{role}", Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
        topics[role] = arn

    names = {k: f"{base}-{k}" for k in ("pager", "ticket", "silent")}
    for key, name in names.items():
        actions = [topics[key]] if key in topics else []
        cw.put_metric_alarm(
            AlarmName=name, Namespace=f"{base}/Flint", MetricName="Time",
            Dimensions=[{"Name": "Operation", "Value": "FrameQuartzLag"}], Statistic="Average",
            Period=60, EvaluationPeriods=3, Threshold=15000.0,
            ComparisonOperator="GreaterThanThreshold", AlarmActions=actions, ActionsEnabled=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    def by_action(prefix):
        out = []
        for page in cw.get_paginator("describe_alarms").paginate(
                AlarmNamePrefix=base, ActionPrefix=prefix, AlarmTypes=["MetricAlarm"]):
            out.extend(a["AlarmName"] for a in page["MetricAlarms"])
        return sorted(out)

    shared = topics["pager"][: topics["pager"].rindex(":") + 1] + f"{base}-"
    assert topics["ticket"].startswith(shared), (
        f"both topic ARNs should share the prefix {shared!r}, got {sorted(topics.values())!r}"
    )
    cases = {
        "pager topic ARN": (topics["pager"], [names["pager"]]),
        "ticket topic ARN": (topics["ticket"], [names["ticket"]]),
        "shared ARN prefix": (shared, sorted([names["pager"], names["ticket"]])),
        "unrelated prefix": (shared + "nothing-", []),
    }
    got = {label: by_action(prefix) for label, (prefix, _) in cases.items()}
    want = {label: expected for label, (_, expected) in cases.items()}
    assert got == want, f"ActionPrefix lookups returned {got!r}, expected {want!r}"

    every = []
    for page in cw.get_paginator("describe_alarms").paginate(AlarmNamePrefix=base):
        every.extend(a["AlarmName"] for a in page["MetricAlarms"])
    assert sorted(every) == sorted(names.values()), (
        f"without ActionPrefix the name prefix should match all three alarms, got {sorted(every)!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
