"""ssm-parameter-update-event-dead-letters-when-the-sns-topic-policy-omits-eventbridge."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-parameter-update-event-dead-letters-when-the-sns-topic-policy-omits-eventbridge"
GROUP = "ssm-eventbridge-sns-sqs-chain"
SERVICES = ["events", "sns", "ssm"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "dead_letter")
#: What the topic's policy lets EventBridge do: "events" grants it sns:Publish for this rule,
#: "owner-only" keeps the default policy, which admits only the topic owner's account.
TOPIC_POLICY = "owner-only"

#: The ERROR_CODE EventBridge files on the dead-lettered event when the topic policy refuses EventBridge's Publish.
DEAD_LETTER_CODE = "NO_PERMISSIONS"

SOURCE = "aws.ssm"
DETAIL_TYPE = "Parameter Store Change"
ATTEMPTS = 3
POLL_S = 60
DESCRIPTION = "parameter whose updates are fanned out"
_TOPIC_GONE = ("NotFound", "NotFoundException")


def _chain(ctx):
    """Parameter -> default-bus rule -> SNS topic -> subscribed SQS queue; the rule target has a DLQ.

    The topic's policy follows TOPIC_POLICY.
    """
    ssm = ctx.client("ssm")
    sns = ctx.client("sns")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-ebfan-")
    ssm.put_parameter(Name=name, Value="v0", Type="String", Description=DESCRIPTION, Tags=[_TAG])
    ctx.on_cleanup(_gone(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    topic = sns.create_topic(Name=name, Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=topic), *_TOPIC_GONE))
    url, arn = _queue(ctx, sqs, name)
    dlq_url, dlq_arn = _queue(ctx, sqs, name + "-dlq")
    partition = arn.split(":")[1]
    rule = name + "-rule"
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    _queue_policy(ctx, sqs, dlq_url, _events_may_send(dlq_arn, rule_arn))
    _queue_policy(ctx, sqs, url, {
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
    })
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone(lambda: sns.unsubscribe(SubscriptionArn=sub), *_TOPIC_GONE))
    if TOPIC_POLICY == "events":
        sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                "Action": "sns:Publish", "Resource": topic,
                "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
            }],
        }))
    pattern = {"source": [SOURCE], "detail-type": [DETAIL_TYPE], "detail": {"name": [name]}}
    got = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    put = events.put_targets(Rule=rule, Targets=[{
        "Id": "topic", "Arn": topic, "DeadLetterConfig": {"Arn": dlq_arn},
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
    }])
    ctx.on_cleanup(
        _gone(lambda: events.remove_targets(Rule=rule, Ids=["topic"]), "ResourceNotFoundException")
    )
    assert put["FailedEntryCount"] == 0, f"the topic target was refused: {put['FailedEntries']!r}"
    return {"name": name, "topic": topic, "url": url, "dlq_url": dlq_url,
            "rule_arn": rule_arn, "partition": partition}


def _until(ctx, chain, url, pick):
    """Overwrite the parameter (up to ATTEMPTS times) until ``pick`` accepts a message on ``url``."""
    seen = {}
    for attempt in range(ATTEMPTS):
        fired = time.monotonic()
        ssm = ctx.client("ssm")
        ssm.put_parameter(Name=chain["name"], Value=f"v{attempt + 1}", Type="String",
                                   Description=DESCRIPTION, Overwrite=True)
        deadline = fired + _budget(ctx, POLL_S)
        while time.monotonic() < deadline:
            _drain(ctx, url, seen)
            hits = [(b, a) for b, a in seen.values() if pick(b)]
            if hits:
                latency = time.monotonic() - fired
                print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                print(f"  [message] {json.dumps(hits[0][0], sort_keys=True)}", flush=True)  # noqa: T201
                print(f"  [attributes] {json.dumps(hits[0][1], sort_keys=True)}", flush=True)  # noqa: T201
                return hits[0]
            time.sleep(1)
    raise AssertionError(f"nothing for this run reached the queue after {ATTEMPTS} overwrite(s); "
                         f"it held {len(seen)} message(s)")


def _assert_event(ctx, chain, event):
    assert event.get("source") == SOURCE, f"source was {event.get('source')!r}"
    assert event.get("detail-type") == DETAIL_TYPE, f"detail-type was {event.get('detail-type')!r}"
    arn = f"arn:{chain['partition']}:ssm:{ctx.region}:{ctx.account}:parameter/{chain['name']}"
    assert event.get("resources") == [arn], f"resources were {event.get('resources')!r}"
    want = {"operation": "Update", "name": chain["name"], "type": "String",
            "description": DESCRIPTION}
    assert event.get("detail") == want, f"detail was {event.get('detail')!r}, expected {want!r}"


_TAG = {"Key": "sim2real", "Value": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget(ctx, want_s, reserve_s=45.0):
    """``want_s``, cut to end ``reserve_s`` before the runner stops this check or teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - reserve_s))


def _poll(ctx, read, done, budget_s, what, interval_s=2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    budget = _budget(ctx, budget_s)
    deadline = time.monotonic() + budget
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(interval_s)
        value = read()
    return value


class _PhaseError(Exception):
    """A non-assertion failure inside a phase, re-raised with the phase's name."""


class _Journal:
    """Phase attribution for an engine that records one verdict per check (rides in the message)."""

    def __init__(self, phases):
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur, tag = name, f"[phase {i}/{len(self.phases)} {name}]"
        print(f"  {tag}", flush=True)  # noqa: T201
        try:
            yield
        except AssertionError as exc:
            self.log.append((name, "MISMATCH", time.monotonic() - t0))
            raise AssertionError(f"{tag} {exc}") from exc
        except Exception as exc:
            self.log.append((name, "ERROR", time.monotonic() - t0))
            raise _PhaseError(f"{tag} {type(exc).__name__}: {exc}") from exc
        self.log.append((name, "PASS", time.monotonic() - t0))

    def dump(self):
        line = " ".join(f"{n}={v}/{s:.0f}s" for n, v, s in self.log)
        print(f"  [phases] {line}", flush=True)  # noqa: T201
        if len(self.log) < len(self.phases):
            depth = f"{len(self.log)}/{len(self.phases)} (stopped in {self.cur!r})"
            print(f"  [phases] DEPTH_REACHED={depth}", flush=True)  # noqa: T201


def _gone(fn, *codes):
    """A teardown running ``fn()`` that treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _queue(ctx, sqs, name):
    """(url, arn) of a new standard queue, deleted at teardown."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _queue_policy(ctx, sqs, url, statement):
    """Set the queue's policy to one statement; teardown removes it before the queue goes."""
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    ctx.on_cleanup(
        _gone(
            lambda: sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": ""}),
            *_QUEUE_GONE,
        )
    )


def _events_may_send(queue_arn, rule_arn):
    return {
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
    }


def _drain(ctx, url, seen):
    """Move every message now on the queue into ``seen`` as (event, attributes), by message id."""
    sqs = ctx.client("sqs")
    while True:
        msgs = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, MessageAttributeNames=["All"]
        ).get("Messages", [])
        if not msgs:
            return
        for m in msgs:
            attrs = {k: v.get("StringValue") for k, v in (m.get("MessageAttributes") or {}).items()}
            seen[m["MessageId"]] = (json.loads(m["Body"]), attrs)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


@tags("axis:negative-delivery", "cap:c7", "concern:e2e", "concern:eventing", "concern:negative-classes", "dp:api", "edge:events>sns:deliver", "edge:ssm>events:deliver", "plane:data")
def run(ctx) -> None:
    """A Parameter Store Change event for a rule whose SNS topic keeps its default owner-only policy
    is dead-lettered with RULE_ARN, TARGET_ARN, ERROR_CODE and ERROR_MESSAGE; no subscriber gets it.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-dlq.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            chain = _chain(ctx)
        with j.phase("trigger"):
            event, attrs = _until(ctx, chain, chain["dlq_url"],
                                  lambda b: b.get("detail", {}).get("operation") == "Update")
        with j.phase("dead_letter"):
            _assert_event(ctx, chain, event)
            assert attrs.get("RULE_ARN") == chain["rule_arn"], f"RULE_ARN was {attrs.get('RULE_ARN')!r}"
            assert attrs.get("TARGET_ARN") == chain["topic"], f"TARGET_ARN was {attrs.get('TARGET_ARN')!r}"
            assert attrs.get("ERROR_CODE") == DEAD_LETTER_CODE, (
                f"ERROR_CODE was {attrs.get('ERROR_CODE')!r}, expected {DEAD_LETTER_CODE!r}"
            )
            refusal = (
                f"User: events.amazonaws.com is not authorized to perform: SNS:Publish on resource: "
                f"{chain['topic']} because no resource-based policy allows the SNS:Publish action"
            )
            # The message goes on to quote SNS's own error, which carries a per-request id.
            assert (attrs.get("ERROR_MESSAGE") or "").startswith(refusal), (
                f"ERROR_MESSAGE was {attrs.get('ERROR_MESSAGE')!r}, expected it to start {refusal!r}"
            )
            retried = sorted({"EXHAUSTED_RETRY_CONDITION", "RETRY_ATTEMPTS"} & set(attrs))
            assert not retried, f"the refused event carries retry attributes {retried!r}"
            stray = {}
            _drain(ctx, chain["url"], stray)
            assert not stray, f"the subscriber of the refusing topic holds {len(stray)} message(s)"
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
