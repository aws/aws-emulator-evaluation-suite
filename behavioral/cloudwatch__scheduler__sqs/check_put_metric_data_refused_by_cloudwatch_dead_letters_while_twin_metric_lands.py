"""put-metric-data-refused-by-cloudwatch-dead-letters-while-twin-metric-lands."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-metric-data-refused-by-cloudwatch-dead-letters-while-twin-metric-lands"
GROUP = "dead-letter"
SERVICES = ["cloudwatch", "scheduler", "sqs"]

_PUT_METRIC = "arn:aws:scheduler:::aws-sdk:cloudwatch:putMetricData"
_TAG_VALUE = "scheduler-cloudwatch-dlq"
_LEAD_S = 45


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30))


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _invoker(ctx, dlq_arns: list) -> str:
    """A Scheduler role that may put any metric and send to the two dead-letter queues."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cwdlq-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "scheduler.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arns},
        ]}),
    )
    return arn


def _queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cwdlq-q-")[:80],
                           tags={"sim2real": _TAG_VALUE})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _receive(sqs, url: str) -> list:
    return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                               MessageAttributeNames=["All"]).get("Messages", [])


def _sum(cw, namespace: str, metric: str, start, end) -> float | None:
    points = cw.get_metric_statistics(
        Namespace=namespace, MetricName=metric, StartTime=start, EndTime=end,
        Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return sum(p["Sum"] for p in points) if points else None


# timing:real-time — schedule: 45 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
@tags(
    "axis:negative-delivery",
    "cap:c4",
    "concern:eventing",
    "concern:metrics",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A PutMetricData call CloudWatch refuses (Value and StatisticValues together) reaches the
    schedule's DLQ with CloudWatch's error and writes no datapoint, while its twin's is readable.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")
    cw = ctx.client("cloudwatch")

    good_dlq_url, good_dlq_arn = _queue(ctx, sqs)
    bad_dlq_url, bad_dlq_arn = _queue(ctx, sqs)
    role = _invoker(ctx, [good_dlq_arn, bad_dlq_arn])

    suffix = ctx.unique_name("s2r")
    metric = "ScheduledPut"
    good_ns = f"Sim2Real/{suffix}/twin"
    bad_ns = f"Sim2Real/{suffix}/refused"
    good_datum = {"MetricName": metric, "Value": 1.0, "Unit": "Count"}
    # The one broken thing: Value and StatisticValues are mutually exclusive in one datum.
    bad_datum = dict(good_datum, StatisticValues={"SampleCount": 1.0, "Sum": 1.0,
                                                  "Minimum": 1.0, "Maximum": 1.0})
    legs = {"good": (good_ns, good_datum, good_dlq_arn), "bad": (bad_ns, bad_datum, bad_dlq_arn)}
    payloads, names = {}, {}
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    for label, (ns, datum, dlq) in legs.items():
        payloads[label] = {"Namespace": ns, "MetricData": [datum]}
        name = ctx.unique_name(f"sim2real-xsvc-cwdlq-{label}-")[:64]
        delay = 2.0
        for attempt in range(10):
            when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=_LEAD_S)
            try:
                sch.create_schedule(
                    Name=name,
                    ScheduleExpression=f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
                    ScheduleExpressionTimezone="UTC",
                    FlexibleTimeWindow={"Mode": "OFF"},
                    State="ENABLED",
                    Target={
                        "Arn": _PUT_METRIC,
                        "RoleArn": role,
                        "Input": json.dumps(payloads[label]),
                        "RetryPolicy": {"MaximumRetryAttempts": 0,
                                        "MaximumEventAgeInSeconds": 300},
                        "DeadLetterConfig": {"Arn": dlq},
                    },
                )
                break
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                    raise
                if attempt == 9:
                    raise
                time.sleep(delay)
                delay = min(delay * 1.5, 10.0)
        ctx.on_cleanup(_teardown(lambda n=name: sch.delete_schedule(Name=n),
                                 "ResourceNotFoundException"))
        names[label] = name

    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    landed, dead = None, []
    while True:
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
        if landed is None:
            landed = _sum(cw, good_ns, metric, start, end)
        if not dead:
            dead = _receive(sqs, bad_dlq_url)
        if landed is not None and dead:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"twin datapoint sum={landed!r}, refused leg dead letters={dead!r}, "
                f"twin dead letters={_receive(sqs, good_dlq_url)!r}"
            )
        time.sleep(2)

    assert landed == 1.0, f"the twin's metric sums to {landed!r}, expected exactly one put of 1.0"
    assert len(dead) == 1, f"the refused schedule dead-lettered {len(dead)} messages: {dead!r}"
    attrs = {k: v.get("StringValue") for k, v in dead[0].get("MessageAttributes", {}).items()}
    observed = (attrs.get("ERROR_CODE"), attrs.get("ERROR_MESSAGE"))
    expected = (
        "InvalidParameterCombination",
        "The parameters MetricData.member.1.Value and MetricData.member.1.StatisticValues are "
        "mutually exclusive and you have specified both.",
    )
    assert observed == expected, f"the dead letter carries {observed!r}, expected {expected!r}; {attrs!r}"
    retry = (attrs.get("EXHAUSTED_RETRY_CONDITION"), attrs.get("RETRY_ATTEMPTS"))
    assert retry == ("MaximumRetryAttempts", "0"), (
        f"a zero-retry policy was exhausted as {retry!r}, expected ('MaximumRetryAttempts', '0')"
    )
    assert attrs.get("TARGET_ARN") == _PUT_METRIC, (
        f"the dead letter names TARGET_ARN {attrs.get('TARGET_ARN')!r}"
    )
    want_arn = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{names['bad']}"
    assert attrs.get("SCHEDULE_ARN") == want_arn, (
        f"the dead letter names SCHEDULE_ARN {attrs.get('SCHEDULE_ARN')!r}, expected {want_arn!r}"
    )
    body = json.loads(dead[0]["Body"])
    assert body == payloads["bad"], f"the dead letter body is {body!r}, expected {payloads['bad']!r}"

    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)
    refused_sum = _sum(cw, bad_ns, metric, start, end)
    assert refused_sum is None, f"the refused namespace holds datapoints summing to {refused_sum!r}"
    leaked = _receive(sqs, good_dlq_url)
    assert leaked == [], f"the twin schedule also dead-lettered: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
