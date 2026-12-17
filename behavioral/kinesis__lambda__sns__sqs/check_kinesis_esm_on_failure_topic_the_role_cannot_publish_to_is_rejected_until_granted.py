"""kinesis-esm-on-failure-topic-the-role-cannot-publish-to-is-rejected-until-granted."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-on-failure-topic-the-role-cannot-publish-to-is-rejected-until-granted"
GROUP = "error-propagation"
SERVICES = ["kinesis", "lambda", "sns", "sqs"]

_HANDLER = """
def handler(event, context):
    raise RuntimeError("batch of %d refused" % len(event["Records"]))
"""

_REFUSAL = "The function execution role does not have permissions to call Publish on SNS"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it re-raises every error except ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 90.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find no group; raise past the budget."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} was recreated for {budget_s}s")
            time.sleep(interval_s)


def _budget(ctx, want_s: float) -> float:
    """``want_s`` bounded by the runner's remaining time, minus a margin."""
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 15.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _mappings_of(lam, fn: str) -> list:
    """The function's mappings, every page."""
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
    return [m for page in pages for m in page["EventSourceMappings"]]


def _drop_mapping(lam, uuid: str, budget_s: float = 150.0) -> None:
    """Delete a mapping, then poll its read until it answers not-found."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping remained {state!r} for {budget_s}s after its delete")
        time.sleep(2)


def _drop_mappings_of(lam, fn: str) -> None:
    for m in _mappings_of(lam, fn):
        _drop_mapping(lam, m["UUID"])


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping whose on-failure topic the execution role may not publish to is refused and no
    mapping exists; once granted sns:Publish the identical create is accepted, and a record its
    function fails then reaches a queue subscribed to that topic.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
    """
    lam = ctx.client("lambda")
    kin = ctx.client("kinesis")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-kotp-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-kotp-t-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-kotp-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    stream = ctx.unique_name("sim2real-xsvc-kotp-s-")
    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, f"stream stayed {summary['StreamStatus']!r}"
        time.sleep(2)
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-xsvc-kotp-r-")
    role_arn = iam.create_role(RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
                               AssumeRolePolicyDocument=json.dumps({
                                   "Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow",
                                       "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="stream-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": stream_arn,
            "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                       "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="stream-read"), "NoSuchEntity"))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    # Registered before the refused create, so a target that accepts it leaves no mapping behind.
    ctx.on_cleanup(lambda: _drop_mappings_of(lam, fn))

    def create():
        return lam.create_event_source_mapping(
            FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
            MaximumRetryAttempts=0, DestinationConfig={"OnFailure": {"Destination": topic_arn}},
            Tags={"sim2real": CHECK})

    # While the stream grant propagates a different refusal can come first; only that one is
    # retried, a bounded number of times.
    refused = None
    for attempt in range(10):
        try:
            made = create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") == _REFUSAL or attempt == 9 \
                    or err["Code"] != "InvalidParameterValueException":
                refused = (err["Code"], err.get("Message"))
                break
            time.sleep(min(2 ** attempt, 12))
        else:
            raise AssertionError(f"a mapping whose role cannot publish to its topic was accepted: "
                                 f"{made.get('State')!r}")
    assert refused == ("InvalidParameterValueException", _REFUSAL), (
        f"an on-failure topic the role cannot publish to answered {refused!r}")
    assert _mappings_of(lam, fn) == [], "the refused create left a mapping on the function"

    iam.put_role_policy(RoleName=role, PolicyName="publish-failures", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish-failures"),
        "NoSuchEntity"))

    # The publish grant propagates; the graded refusal is retried a bounded number of times.
    for attempt in range(10):
        try:
            made = create()
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _REFUSAL or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    uuid = made["UUID"]
    ctx.on_cleanup(lambda: _drop_mapping(lam, uuid))
    assert made["DestinationConfig"]["OnFailure"]["Destination"] == topic_arn, (
        f"the accepted mapping stored {made.get('DestinationConfig')!r}")

    put = kin.put_record(StreamName=stream, PartitionKey="k", Data=b"one failing record")
    deadline = time.monotonic() + _budget(ctx, 300.0)
    records: list = []
    while not records:
        for m in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=10).get("Messages", []):
            records.append(json.loads(m["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        if not records:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
            assert time.monotonic() < deadline, (
                f"no record reached the topic's subscriber; the mapping is {state!r}")
    assert len(records) == 1, f"one failed record produced {len(records)} messages"
    info = records[0].get("KinesisBatchInfo", {})
    assert (info.get("streamArn"), info.get("startSequenceNumber")) == (
        stream_arn, put["SequenceNumber"]), "the relayed record does not point at the failed record"
    assert records[0].get("requestContext", {}).get("condition") == "RetryAttemptsExhausted", (
        f"the relayed record's condition is {records[0].get('requestContext')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
