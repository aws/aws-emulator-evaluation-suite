"""codebuild-build-succeeded-event-fans-out-through-an-sns-topic-to-its-queue-subscriber."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-build-succeeded-event-fans-out-through-an-sns-topic-to-its-queue-subscriber"
GROUP = "codebuild-eventbridge-sns-sqs-chain"
SERVICES = ["codebuild", "events", "sns"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")


_TAG = {"Key": "sim2real", "Value": CHECK}
_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _budget(ctx, want_s):
    """``want_s``, cut to end before the runner stops this check: a quarter of what is left, at
    most 45 s, stays for the assertions and teardown."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(0.0, min(want_s, left - min(45.0, 0.25 * left)))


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
    """(url, arn) of a new standard queue; its teardown is registered before it exists."""
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=sqs.get_queue_url(QueueName=name)[
        "QueueUrl"]), *_QUEUE_GONE))
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _queue_policy(sqs, url, statement):
    """Set the queue's policy to one statement; it goes with the queue."""
    policy = {"Version": "2012-10-17", "Statement": [statement]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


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


def _delete_role(iam, name):
    """Delete the role and its inline policies; a role already gone is done."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _role(ctx, name, principal, statements=()):
    """A role only ``principal``, acting for this account, may assume, with ``statements``
    inline; deleted at teardown."""
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])[
        "Role"]["Arn"]
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="chain", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": list(statements)}))
    return arn


def _rule(ctx, name, pattern, target):
    """A default-bus rule for ``pattern`` whose one target is ``target``; returns the rule ARN."""
    events = ctx.client("events")
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=name), "ResourceNotFoundException"))
    arn = events.put_rule(Name=name, EventPattern=json.dumps(pattern), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.remove_targets(Rule=name, Ids=[target["Id"]]),
                         "ResourceNotFoundException"))
    put = events.put_targets(Rule=name, Targets=[target])
    assert put["FailedEntryCount"] == 0, f"the target was refused: {put['FailedEntries']!r}"
    return arn


def _envelope(ctx, event):
    """The envelope every AWS service event carries, for this chain's source and detail type."""
    assert event.get("source") == SOURCE, f"source was {event.get('source')!r}"
    assert event.get("detail-type") == DETAIL_TYPE, f"detail-type was {event.get('detail-type')!r}"
    assert event.get("version") == "0", f"version was {event.get('version')!r}"
    assert event.get("account") == ctx.account, "account was not the caller's account"
    assert event.get("region") == ctx.region, f"region was {event.get('region')!r}"
    assert isinstance(event.get("id"), str) and event["id"], f"id was {event.get('id')!r}"
    assert isinstance(event.get("time"), str) and event["time"].endswith("Z"), (
        f"time was {event.get('time')!r}"
    )


def _retry_new_role(ctx, create, code, what):
    """Call ``create`` until it stops failing with ``code`` (a new role not yet visible to the
    service) within the budget; the timeout names the service's last refusal."""
    last = {}

    def attempt():
        try:
            create()
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            last["error"] = exc.response["Error"].get("Message")
            return False

    try:
        _poll(ctx, attempt, bool, 90, what)
    except AssertionError as exc:
        raise AssertionError(f"{exc}; last refusal: {last.get('error')!r}") from exc

SOURCE = "aws.codebuild"
DETAIL_TYPE = "CodeBuild Build State Change"
#: A build finishes about 10 s after StartBuild, before a new rule may be in effect: another
#: build covers that, each matched by the build id its event carries.
ATTEMPTS = 3
POLL_S = 75
IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo sim2real\n"
_TOPIC_GONE = ("NotFound", "NotFoundException")
#: The shortest pending window KMS allows before it deletes a key.
KEY_WINDOW_DAYS = 7


def _settle_build(ctx, cb, build):
    """A teardown that stops the build if it still runs and waits for it to finish."""

    def run_undo() -> None:
        def status():
            return cb.batch_get_builds(ids=[build])["builds"][0]["buildStatus"]

        if status() == "IN_PROGRESS":
            try:
                cb.stop_build(id=build)
            except ClientError:
                # A stop refused because it ended between the read and the stop is done.
                if status() == "IN_PROGRESS":
                    raise
        _poll(ctx, lambda: cb.batch_get_builds(ids=[build])["builds"][0]["buildStatus"],
              lambda s: s != "IN_PROGRESS", 300, f"build {build} to finish")

    return run_undo


def _schedule_key_deletion(kms, made):
    """A teardown scheduling the key's deletion after the shortest window AWS allows."""

    def run_undo() -> None:
        if not made:
            return
        try:
            if kms.describe_key(KeyId=made["key"])["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
            kms.schedule_key_deletion(KeyId=made["key"], PendingWindowInDays=KEY_WINDOW_DAYS)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _topic_key(ctx, partition, rule_arn, topic_arn):
    """A new symmetric key the account administers and only this rule may use for this topic."""
    kms = ctx.client("kms")
    made = {}
    ctx.on_cleanup(_schedule_key_deletion(kms, made))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "Account", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "RulePublishes", "Effect": "Allow",
         "Principal": {"Service": "events.amazonaws.com"},
         "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
         "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn},
                       "StringEquals": {"kms:EncryptionContext:aws:sns:topicArn": topic_arn}}},
    ]}
    made["key"] = kms.create_key(
        Description=f"{CHECK} topic key", Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    kms.enable_key_rotation(KeyId=made["key"])
    return made["key"]


def _chain(ctx):
    """NO_SOURCE project -> default-bus rule -> SNS topic (admits this rule) -> subscribed queue."""
    cb = ctx.client("codebuild")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ebcbsns-")
    # The build logs to a group of its own (CodeBuild projects should log), deleted at teardown.
    group = f"/sim2real/codebuild/{name}"
    ctx.on_cleanup(_gone(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ).removesuffix(":*")
    role_arn = _role(ctx, name, "codebuild.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{group_arn}:*"}])
    ctx.on_cleanup(_gone(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    def create():
        cb.create_project(
            name=name,
            source={"type": "NO_SOURCE", "buildspec": BUILDSPEC},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={"type": "LINUX_CONTAINER", "image": IMAGE,
                         "computeType": "BUILD_GENERAL1_SMALL"},
            serviceRole=role_arn,
            logsConfig={"cloudWatchLogs": {"status": "ENABLED", "groupName": group},
                        "s3Logs": {"status": "DISABLED"}},
            timeoutInMinutes=5,
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    # A new role's trust is not yet visible to CodeBuild: retried within the budget.
    _retry_new_role(ctx, create, "InvalidInputException", "the project to accept its new role")
    partition = group_arn.split(":")[1]
    rule = name + "-rule"
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    topic_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{name}"
    # The topic is encrypted with a key of its own (topics should be); its deletion is scheduled
    # only after the topic is gone, as this cleanup is registered before the topic's.
    key = _topic_key(ctx, partition, rule_arn, topic_arn)
    ctx.on_cleanup(_gone(lambda: sns.delete_topic(TopicArn=topic_arn), *_TOPIC_GONE))
    topic = sns.create_topic(Name=name, Attributes={"KmsMasterKeyId": key}, Tags=[_TAG])[
        "TopicArn"]
    assert topic == topic_arn, f"CreateTopic returned {topic!r}, expected {topic_arn!r}"
    url, arn = _queue(ctx, sqs, name)
    _queue_policy(sqs, url, {
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
    })
    made = {}
    ctx.on_cleanup(_gone(lambda: made and sns.unsubscribe(SubscriptionArn=made["sub"]),
                         *_TOPIC_GONE))
    made["sub"] = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn,
                                ReturnSubscriptionArn=True)["SubscriptionArn"]
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sns:Publish", "Resource": topic,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    }))
    pattern = {"source": [SOURCE], "detail-type": [DETAIL_TYPE], "detail": {"project-name": [name]}}
    got = _rule(ctx, rule, pattern, {"Id": "topic", "Arn": topic})
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    return {"name": name, "topic": topic, "url": url, "builds": [], "seen": {}}


def _fire(ctx, chain, attempt):
    cb = ctx.client("codebuild")
    build = cb.start_build(projectName=chain["name"])["build"]["arn"]
    chain["builds"].append(build)
    ctx.on_cleanup(_settle_build(ctx, cb, build))


def _seen(ctx, chain):
    """The first SNS Notification on the queue whose Message is a SUCCEEDED event of this run."""
    _drain(ctx, chain["url"], chain["seen"])
    for body, _ in chain["seen"].values():
        if body.get("Type") != "Notification":
            continue
        inner = json.loads(body.get("Message") or "{}")
        d = inner.get("detail", {})
        if d.get("build-id") in chain["builds"] and d.get("build-status") == "SUCCEEDED":
            return body
    return None


def _assert_last(ctx, chain, body):
    assert body.get("TopicArn") == chain["topic"], f"TopicArn was {body.get('TopicArn')!r}"
    for field in ("MessageId", "Timestamp", "Signature", "SigningCertURL", "UnsubscribeURL"):
        assert isinstance(body.get(field), str) and body[field], f"{field} was {body.get(field)!r}"
    event = json.loads(body["Message"])
    _envelope(ctx, event)
    d = event["detail"]
    build = d["build-id"]
    assert event.get("resources") == [build], f"resources were {event.get('resources')!r}"
    got = {k: d.get(k) for k in ("project-name", "build-status", "current-phase")}
    want = {"project-name": chain["name"], "build-status": "SUCCEEDED", "current-phase": "COMPLETED"}
    assert got == want, f"detail fields were {got!r}, expected {want!r}"
    info = d.get("additional-information") or {}
    assert info.get("build-complete") is True, f"build-complete was {info.get('build-complete')!r}"
    assert info.get("environment", {}).get("image") == IMAGE, (
        f"environment was {info.get('environment')!r}"
    )


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:codebuild>events:deliver", "edge:events>sns:deliver", "edge:sns>sqs:deliver", "plane:data")
def run(ctx) -> None:
    """A NO_SOURCE build's SUCCEEDED CodeBuild Build State Change event, routed by a default-bus
    rule to an SNS topic whose policy admits that rule, reaches the topic's SQS subscriber as
    a Notification whose Message is the event, with the build, project and completed phase.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-build-notifications.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-and-json-formats.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-key-management.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            chain = _chain(ctx)
        with j.phase("trigger"):
            hit = None
            for attempt in range(ATTEMPTS):
                fired = time.monotonic()
                _fire(ctx, chain, attempt)
                deadline = fired + _budget(ctx, POLL_S)
                while hit is None and time.monotonic() < deadline:
                    hit = _seen(ctx, chain)
                    if hit is None:
                        time.sleep(2)
                if hit is not None:
                    latency = time.monotonic() - fired
                    print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                    print(f"  [last-hop] {json.dumps(hit, sort_keys=True, default=str)}", flush=True)  # noqa: T201
                    break
            assert hit is not None, f"nothing for this run reached the last hop after {ATTEMPTS} trigger(s)"
        with j.phase("far_end"):
            _assert_last(ctx, chain, hit)
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
