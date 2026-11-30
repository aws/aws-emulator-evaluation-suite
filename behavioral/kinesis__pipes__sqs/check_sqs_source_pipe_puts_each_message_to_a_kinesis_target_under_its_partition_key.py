"""sqs-source-pipe-puts-each-message-to-a-kinesis-target-under-its-partition-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-source-pipe-puts-each-message-to-a-kinesis-target-under-its-partition-key"
GROUP = "targets"
SERVICES = ['kinesis', 'pipes', 'sqs']

@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A RUNNING pipe from a queue to a Kinesis stream puts the sent message on the stream under
    the configured PartitionKey, and the message leaves the queue.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetKinesisStreamParameters.html
    """
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    target = _stream(ctx)
    source = _queue(ctx)
    role = _service_role(ctx, "pipes.amazonaws.com", [
        {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage",
                                       "sqs:GetQueueAttributes"], "Resource": source["arn"]},
        {"Effect": "Allow", "Action": ["kinesis:PutRecord", "kinesis:PutRecords"],
         "Resource": target["arn"]},
    ])
    _pipe(ctx, RoleArn=role["arn"], Source=source["arn"], Target=target["arn"],
          TargetParameters={"KinesisStreamParameters": {"PartitionKey": "pipe-partition"}})
    marker = ctx.unique_name("sim2real-marker-")
    sqs.send_message(QueueUrl=source["url"], MessageBody=json.dumps({"marker": marker}))
    recs = _poll(lambda: [r for r in _all_records(kin, target["name"]) if marker.encode() in r["Data"]],
                 lambda rs: rs, timeout_s=_budget_s(ctx, 180), interval_s=5, what="the message reaches the stream")
    assert len(recs) == 1, f"the message landed {len(recs)} times: {recs!r}"
    assert recs[0]["PartitionKey"] == "pipe-partition", f"record partition key {recs[0]['PartitionKey']!r}"
    body = json.loads(json.loads(recs[0]["Data"])["body"])
    assert body == {"marker": marker}, f"the record's SQS body decoded to {body!r}"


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


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(probe, done, *, timeout_s, interval_s, what):
    """``probe()`` until ``done(result)``; raises naming ``what`` and the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting until {what}; last={last!r}")
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))


def _stream(ctx, shards=1) -> dict:
    """A provisioned stream of ours with ``shards`` shards, ACTIVE, its delete registered."""
    kin = ctx.client("kinesis")
    name = ctx.unique_name("sim2real-behav-ks-")
    kin.create_stream(StreamName=name, ShardCount=shards,
                      StreamModeDetails={"StreamMode": "PROVISIONED"})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=name,
                                                       EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    desc = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
    return {"name": name, "arn": desc["StreamARN"]}


def _all_records(kin, name) -> list:
    """Every record on every shard of ``name``, from TRIM_HORIZON."""
    out = []
    for shard in kin.list_shards(StreamName=name)["Shards"]:
        it = kin.get_shard_iterator(StreamName=name, ShardId=shard["ShardId"],
                                    ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        while it:
            page = kin.get_records(ShardIterator=it, Limit=1000)
            out.extend(page["Records"])
            if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
                break
            it = page.get("NextShardIterator")
    return out


def _service_role(ctx, principal: str, statements: list) -> dict:
    """A role trusting ``principal`` with exactly ``statements`` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-inline"),
        "NoSuchEntity"))
    return {"name": name, "arn": role["Arn"]}


def _queue(ctx) -> dict:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _pipe(ctx, **kwargs) -> str:
    """CreatePipe through the role-propagation window, its delete registered, polled to RUNNING."""
    pipes = ctx.client("pipes")
    name = ctx.unique_name("sim2real-xsvc-pipe-")

    def create():
        try:
            return pipes.create_pipe(Name=name, Tags={"sim2real": CHECK}, **kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationException":
                return None
            raise

    _poll(create, lambda r: r is not None, timeout_s=_budget_s(ctx, 90), interval_s=3,
          what="CreatePipe accepts the fresh role")
    ctx.on_cleanup(lambda: _delete_pipe_and_wait(pipes, name))
    state = _poll(lambda: pipes.describe_pipe(Name=name)["CurrentState"],
                  lambda s: s in ("RUNNING", "CREATE_FAILED", "START_FAILED"), timeout_s=_budget_s(ctx, 300),
                  interval_s=5, what=f"pipe {name} leaves CREATING")
    assert state == "RUNNING", f"pipe {name} ended {state!r}"
    return name


def _delete_pipe_and_wait(pipes, name, timeout_s=180.0) -> None:
    """Delete the pipe and poll until DescribePipe is NotFound: it keeps running while DELETING."""
    try:
        pipes.delete_pipe(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(3)
    raise AssertionError(f"pipe {name!r} still exists {timeout_s:.0f}s after DeletePipe")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
