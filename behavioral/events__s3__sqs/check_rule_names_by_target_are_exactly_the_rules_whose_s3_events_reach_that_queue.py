"""rule-names-by-target-are-exactly-the-rules-whose-s3-events-reach-that-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-names-by-target-are-exactly-the-rules-whose-s3-events-reach-that-queue"
GROUP = "eventing"
SERVICES = ["events", "s3", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wipe_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _names_by_target(ev, target_arn: str) -> tuple[set, int]:
    """Every rule name ListRuleNamesByTarget gives for ``target_arn``, one per page; (names, pages)."""
    names: set = set()
    pages = 0
    token = None
    while True:
        kwargs = {"TargetArn": target_arn, "Limit": 1}
        if token:
            kwargs["NextToken"] = token
        page = ev.list_rule_names_by_target(**kwargs)
        pages += 1
        assert len(page["RuleNames"]) <= 1, f"a Limit=1 page held {len(page['RuleNames'])} names"
        names.update(page["RuleNames"])
        token = page.get("NextToken")
        if not token:
            return names, pages
        assert pages < 20, "ListRuleNamesByTarget kept returning a NextToken"


def _listing_settles(ev, target_arn: str, want: set, budget_s: float = 60.0) -> set:
    deadline = time.monotonic() + budget_s
    while True:
        names, _ = _names_by_target(ev, target_arn)
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


def _rules_heard(sqs, url: str) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    heard = []
    for m in got.get("Messages", []):
        heard.append(json.loads(m["Body"])["rule"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return heard


def _deliveries(s3, sqs, bucket: str, urls: dict, want: dict, stem: str) -> dict:
    """Upload fresh keys until every queue has heard each rule in ``want``; what each heard."""
    heard = {label: set() for label in urls}
    for attempt in range(8):
        s3.put_object(Bucket=bucket, Key=f"{stem}-{attempt}.txt", Body=b"x")
        until = time.monotonic() + 20
        while time.monotonic() < until:
            for label, url in urls.items():
                heard[label].update(_rules_heard(sqs, url))
            if all(want[label] <= heard[label] for label in urls):
                return heard
    return heard


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRuleNamesByTarget pages, for each queue, exactly the rules whose S3 events reach it,
    and a rule whose target is removed leaves that queue's listing.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_ListRuleNamesByTarget.html
    """
    ev = ctx.client("events")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")

    bucket = ctx.unique_name("sim2real-xsvc-bytarget-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _wipe_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})

    urls, arns = {}, {}
    for label in ("left", "right"):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        urls[label] = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=urls[label]: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        arns[label] = sqs.get_queue_attributes(
            QueueUrl=urls[label], AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pattern = json.dumps({"source": ["aws.s3"], "detail-type": ["Object Created"],
                          "detail": {"bucket": {"name": [bucket]}}})
    plan = {"one": "left", "two": "left", "three": "right"}
    rules, rule_arns = {}, {}
    for key in plan:
        rules[key] = ctx.unique_name(f"sim2real-xsvc-{key}-")
        rule_arns[key] = ev.put_rule(Name=rules[key], EventPattern=pattern,
                                     Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
        ctx.on_cleanup(_teardown(lambda r=rules[key]: ev.delete_rule(Name=r),
                                 "ResourceNotFoundException"))

    for label in urls:
        sources = [rule_arns[k] for k, q in plan.items() if q == label]
        policy = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": arns[label],
            "Condition": {"ArnEquals": {"aws:SourceArn": sources}}}]}
        sqs.set_queue_attributes(QueueUrl=urls[label], Attributes={"Policy": json.dumps(policy)})

    for key, label in plan.items():
        put = ev.put_targets(Rule=rules[key], Targets=[{
            "Id": "q", "Arn": arns[label],
            "InputTransformer": {"InputPathsMap": {}, "InputTemplate":
                                 '{"rule": "<aws.events.rule-name>"}'}}])
        assert put["FailedEntryCount"] == 0, f"PutTargets refused: {put['FailedEntries']!r}"
        ctx.on_cleanup(_teardown(lambda r=rules[key]: ev.remove_targets(Rule=r, Ids=["q"]),
                                 "ResourceNotFoundException"))

    want = {label: {rules[k] for k, q in plan.items() if q == label} for label in urls}
    for label in urls:
        listed = _listing_settles(ev, arns[label], want[label])
        assert listed == want[label], (
            f"{label} queue listed {len(listed)} rule(s), {len(listed & want[label])} of the "
            f"{len(want[label])} that target it")
    _, pages = _names_by_target(ev, arns["left"])
    assert pages >= 2, f"two rules at Limit=1 came back in {pages} page(s)"

    heard = _deliveries(s3, sqs, bucket, urls, want, "first")
    for label in urls:
        assert heard[label] == want[label], (
            f"{label} queue heard from {len(heard[label] & want[label])} of its "
            f"{len(want[label])} listed rules and {len(heard[label] - want[label])} other(s)")

    ev.remove_targets(Rule=rules["two"], Ids=["q"])
    left_now = _listing_settles(ev, arns["left"], {rules["one"]})
    assert left_now == {rules["one"]}, (
        f"after RemoveTargets the left queue still lists {len(left_now)} rule(s)")
    remaining, _ = _names_by_target(ev, arns["right"])
    assert remaining == want["right"], "removing a left target changed the right queue's listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
