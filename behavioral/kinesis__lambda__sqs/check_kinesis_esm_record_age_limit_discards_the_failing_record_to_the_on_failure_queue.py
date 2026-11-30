"""kinesis-esm-record-age-limit-discards-the-failing-record-to-the-on-failure-queue."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-record-age-limit-discards-the-failing-record-to-the-on-failure-queue"
GROUP = "stream-failure-handling"
SERVICES = ["kinesis", "lambda", "sqs"]

_HANDLER = '''
import base64
import json
import os

import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    records = event["Records"]
    seen = {
        "seqs": [r["kinesis"]["sequenceNumber"] for r in records],
        "data": [base64.b64decode(r["kinesis"]["data"]).decode() for r in records],
    }
    _sqs.send_message(QueueUrl=os.environ["SEEN_QUEUE_URL"], MessageBody=json.dumps(seen))
    if "stuck" in seen["data"]:
        raise RuntimeError("record cannot be processed")
    return {"processed": len(records)}
'''

_MAX_AGE_S = 60


def _left(ctx, cap_s: float) -> float:
    """A wait's budget: ``cap_s``, cut to what the run has left less a margin for cleanup."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 30.0))


def _swallow(undo, *gone: str):
    """Run ``undo`` as a cleanup that returns only when the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _gone(read, code: str, what: str, budget_s: float = 45.0) -> None:
    """Poll ``read`` until it raises ``code``; any other error raises."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"{what} still present {budget_s:.0f} s after its delete")


def _drop_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    _gone(lambda: lam.get_event_source_mapping(UUID=uuid), "ResourceNotFoundException",
          f"event source mapping {uuid}")


def _retry_on(fn, code: str, attempts: int = 8):
    """Call ``fn``, backing off while IAM propagation makes AWS answer ``code``."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _until_role_can_send(lam, fn: str, attempts: int = 10) -> None:
    """Invoke ``fn`` with an empty batch until its role's SendMessage grant has propagated."""
    delay = 2.0
    for attempt in range(attempts):
        out = lam.invoke(FunctionName=fn, Payload=json.dumps({"Records": []}).encode())
        body = out["Payload"].read()
        if "FunctionError" not in out:
            return
        if attempt == attempts - 1:
            raise AssertionError(f"an empty-batch invoke kept failing: {body[:300]!r}")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _new_queue(ctx, sqs, label: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-kage-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_swallow(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    return url, arn


def _drain(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    msgs = got.get("Messages", [])
    if msgs:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]} for i, m in enumerate(msgs)])
    return [json.loads(m["Body"]) for m in msgs]


# timing:real-time — ttl: 60 s https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """With unlimited retries, a record the handler fails is discarded once it outlives
    MaximumRecordAgeInSeconds: the on-failure queue gets its RecordAgeExceeded pointer, and the
    next batch carries only the record put after it, never the discarded one.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/kinesis-on-failure-destination.html
    """
    lam = ctx.client("lambda")
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    stream = ctx.unique_name("sim2real-xsvc-kage-stream-")
    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_swallow(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=stream,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kin.describe_stream_summary(StreamName=stream)[
        "StreamDescriptionSummary"]["StreamARN"]

    seen_url, seen_arn = _new_queue(ctx, sqs, "seen")
    fail_url, fail_arn = _new_queue(ctx, sqs, "onfail")

    role = ctx.unique_name("sim2real-xsvc-kage-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: _drop_role(iam, role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:DescribeStream",
                    "kinesis:DescribeStreamSummary", "kinesis:ListShards"],
         "Resource": stream_arn},
        {"Effect": "Allow", "Action": "kinesis:ListStreams", "Resource": "*"},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": [seen_arn, fail_arn]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="read-stream-send-queues",
                        PolicyDocument=json.dumps(policy))

    fn = ctx.unique_name("sim2real-xsvc-kage-fn-")
    fn_arn = _retry_on(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
        Environment={"Variables": {"SEEN_QUEUE_URL": seen_url}}, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")["FunctionArn"]
    ctx.on_cleanup(_swallow(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    _until_role_can_send(lam, fn)
    _drain(sqs, seen_url)

    esm = _retry_on(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
        BatchSize=10, MaximumRetryAttempts=-1, MaximumRecordAgeInSeconds=_MAX_AGE_S,
        BisectBatchOnFunctionError=False,
        DestinationConfig={"OnFailure": {"Destination": fail_arn}},
    ), "InvalidParameterValueException")
    uuid = esm["UUID"]
    ctx.on_cleanup(_swallow(lambda: _drop_mapping(lam, uuid), "ResourceNotFoundException"))

    deadline = time.monotonic() + _left(ctx, 180.0)
    state = esm["State"]
    while state != "Enabled":
        assert time.monotonic() < deadline, f"mapping never reached Enabled; last state {state!r}"
        time.sleep(2)
        state = lam.get_event_source_mapping(UUID=uuid)["State"]

    stuck = kin.put_record(StreamName=stream, Data=b"stuck", PartitionKey="pk")
    stuck_seq, shard_id = stuck["SequenceNumber"], stuck["ShardId"]

    sightings: list[dict] = []
    pointers: list[dict] = []
    deadline = time.monotonic() + _left(ctx, 420.0)
    while not pointers:
        assert time.monotonic() < deadline, (
            f"no on-failure record arrived; the handler saw {len(sightings)} batch(es)")
        pointers.extend(_drain(sqs, fail_url))
        sightings.extend(_drain(sqs, seen_url))

    follower = kin.put_record(StreamName=stream, Data=b"follower", PartitionKey="pk",
                              SequenceNumberForOrdering=stuck_seq)
    follower_seq = follower["SequenceNumber"]
    assert follower["ShardId"] == shard_id, (
        f"both records must share the one shard, got {follower['ShardId']!r} and {shard_id!r}")

    # The follower sits behind the discarded record on the one shard: had the mapping kept
    # retrying it, every batch carrying the follower would carry it too.
    deadline = time.monotonic() + _left(ctx, 180.0)
    while not any("follower" in s["data"] for s in sightings):
        assert time.monotonic() < deadline, (
            f"the record put after the discard never reached the handler; saw {sightings!r}")
        sightings.extend(_drain(sqs, seen_url))
    pointers.extend(_drain(sqs, fail_url))

    carrying = [s for s in sightings if "follower" in s["data"]]
    assert all(s["seqs"] == [follower_seq] for s in carrying), (
        f"batches carrying the later record must hold it alone, got {carrying!r}")

    assert len(pointers) == 1, f"expected one on-failure record, got {len(pointers)}: {pointers!r}"
    rec = pointers[0]
    ctx_part = rec["requestContext"]
    assert ctx_part["condition"] == "RecordAgeExceeded", (
        f"the discard must name the age limit, condition was {ctx_part['condition']!r}")
    assert ctx_part["functionArn"] == fn_arn, (
        "requestContext.functionArn must be the mapped function's ARN; got one of "
        f"length {len(ctx_part['functionArn'])}")
    assert sorted(rec) == ["KinesisBatchInfo", "requestContext", "timestamp", "version"], (
        f"an age discard carries batch metadata only, got top-level keys {sorted(rec)!r}")
    assert rec["version"] == "1.0", f"invocation record version was {rec['version']!r}"
    invokes = ctx_part["approximateInvokeCount"]
    assert isinstance(invokes, int) and invokes >= 1, (
        f"approximateInvokeCount must be a positive integer, got {invokes!r}")
    info = rec["KinesisBatchInfo"]
    got = (info["shardId"], info["startSequenceNumber"], info["endSequenceNumber"],
           info["batchSize"], info["streamArn"])
    want = (shard_id, stuck_seq, stuck_seq, 1, stream_arn)
    assert got == want, (
        "KinesisBatchInfo must point at exactly the discarded record: (shard, start, end, size, "
        f"stream) matched {[g == w for g, w in zip(got, want)]!r}, batchSize {info['batchSize']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
