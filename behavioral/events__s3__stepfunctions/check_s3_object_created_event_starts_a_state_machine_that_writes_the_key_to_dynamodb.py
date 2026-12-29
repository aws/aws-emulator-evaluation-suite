"""s3-object-created-event-starts-a-state-machine-that-writes-the-key-to-dynamodb."""

from __future__ import annotations

import contextlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-object-created-event-starts-a-state-machine-that-writes-the-key-to-dynamodb"
GROUP = "s3-eventbridge-sfn-dynamodb-chain"
SERVICES = ["events", "s3", "stepfunctions"]
#: The beats, in order; a failure names the one it stopped in.
PHASES = ("wire", "trigger", "far_end")
#: Whether the rule target's role may states:StartExecution on the machine.
EVENTS_ROLE_MAY_START = True

SOURCE = "aws.s3"
DETAIL_TYPE = "Object Created"
ATTEMPTS = 3
POLL_S = 90


def _delete_role(iam, name):
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _role(ctx, iam, name, principal, statements):
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])[
        "Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="chain", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _empty_and_delete(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _chain(ctx):
    """Bucket (EventBridge on) -> default-bus rule -> standard state machine -> DynamoDB PutItem.

    The rule's target has a DLQ; its role may start the machine only when EVENTS_ROLE_MAY_START.
    """
    s3 = ctx.client("s3")
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-ebch-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_notification_configuration(
        Bucket=name, NotificationConfiguration={"EventBridgeConfiguration": {}}
    )
    table_arn = ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=[_TAG],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    partition = table_arn.split(":")[1]
    sfn_role = _role(ctx, iam, name + "-sfn", "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}])
    definition = {
        "StartAt": "Write",
        "States": {"Write": {
            "Type": "Task",
            "Resource": f"arn:{partition}:states:::dynamodb:putItem",
            "Parameters": {"TableName": name, "Item": {
                "pk": {"S.$": "$.detail.object.key"},
                "bucket": {"S.$": "$.detail.bucket.name"},
                "etag": {"S.$": "$.detail.object.etag"},
                "source": {"S.$": "$.source"},
            }},
            "End": True,
        }},
    }
    _poll(ctx, lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", 120, f"table {name} to be active")
    made = {}

    def create():
        try:
            made["arn"] = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=sfn_role, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            return True
        except ClientError as exc:
            # A new role's trust is not yet visible to Step Functions: retry within the budget.
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            return False

    _poll(ctx, create, bool, 90, "the state machine to accept its new role")
    machine = made["arn"]
    ctx.on_cleanup(
        _gone(lambda: sfn.delete_state_machine(stateMachineArn=machine), "StateMachineDoesNotExist")
    )
    start = [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": machine}]
    events_role = _role(ctx, iam, name + "-events", "events.amazonaws.com",
                        start if EVENTS_ROLE_MAY_START else [])
    dlq_url, dlq_arn = _queue(ctx, sqs, name + "-dlq")
    rule = name + "-rule"
    rule_arn = f"arn:{partition}:events:{ctx.region}:{ctx.account}:rule/{rule}"
    _queue_policy(ctx, sqs, dlq_url, _events_may_send(dlq_arn, rule_arn))
    pattern = {"source": [SOURCE], "detail-type": [DETAIL_TYPE],
               "detail": {"bucket": {"name": [name]}}}
    got = events.put_rule(Name=rule, EventPattern=json.dumps(pattern), Tags=[_TAG])["RuleArn"]
    ctx.on_cleanup(_gone(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    assert got == rule_arn, f"PutRule returned {got!r}, expected {rule_arn!r}"
    put = events.put_targets(Rule=rule, Targets=[{
        "Id": "machine", "Arn": machine, "RoleArn": events_role,
        "DeadLetterConfig": {"Arn": dlq_arn},
        "RetryPolicy": {"MaximumRetryAttempts": 0, "MaximumEventAgeInSeconds": 60},
    }])
    ctx.on_cleanup(
        _gone(lambda: events.remove_targets(Rule=rule, Ids=["machine"]), "ResourceNotFoundException")
    )
    assert put["FailedEntryCount"] == 0, f"the machine target was refused: {put['FailedEntries']!r}"
    return {"bucket": name, "table": name, "machine": machine, "events_role": name + "-events",
            "partition": partition, "dlq_url": dlq_url, "rule_arn": rule_arn, "puts": {}}


def _put(ctx, chain, attempt):
    s3 = ctx.client("s3")
    key = f"{chain['bucket']}/object-{attempt}.txt"
    etag = s3.put_object(Bucket=chain["bucket"], Key=key, Body=key.encode())["ETag"]
    chain["puts"][key] = etag.strip('"')
    return key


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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:e2e", "concern:eventing", "dp:api", "edge:events>stepfunctions:invoke", "edge:s3>events:deliver", "edge:stepfunctions>dynamodb:write", "plane:data")
def run(ctx) -> None:
    """An object put into a bucket with EventBridge on starts, through a default-bus rule, a state
    machine whose DynamoDB putItem task writes the event's key, bucket, ETag and source.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ev-events.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/connect-ddb.html
    """
    j = _Journal(PHASES)
    try:
        with j.phase("wire"):
            chain = _chain(ctx)
        ddb = ctx.client("dynamodb")
        with j.phase("trigger"):
            item = None
            for attempt in range(ATTEMPTS):
                fired = time.monotonic()
                key = _put(ctx, chain, attempt)
                deadline = fired + _budget(ctx, POLL_S)
                while item is None and time.monotonic() < deadline:
                    item = ddb.get_item(
                        TableName=chain["table"], Key={"pk": {"S": key}}, ConsistentRead=True
                    ).get("Item")
                    if item is None:
                        time.sleep(2)
                if item is not None:
                    latency = time.monotonic() - fired
                    print(f"  [latency] {latency:.1f}s attempt={attempt + 1}", flush=True)  # noqa: T201
                    print(f"  [item] {json.dumps(item, sort_keys=True)}", flush=True)  # noqa: T201
                    break
            assert item is not None, f"no item reached the table after {ATTEMPTS} put(s)"
        with j.phase("far_end"):
            key = item["pk"]["S"]
            want = {"pk": {"S": key}, "bucket": {"S": chain["bucket"]},
                    "etag": {"S": chain["puts"][key]}, "source": {"S": SOURCE}}
            assert item == want, f"the item was {item!r}, expected {want!r}"
    finally:
        j.dump()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
