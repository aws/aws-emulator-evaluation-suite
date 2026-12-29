"""kinesis-esm-bisect-narrows-the-on-failure-discard-to-the-poison-record."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-bisect-narrows-the-on-failure-discard-to-the-poison-record"
GROUP = "stream-bisect"
SERVICES = ["kinesis", "lambda", "sqs"]

_RECORDS = 4
_POISON = 2
_RETRIES = 3
_WINDOW_S = 5
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_HANDLER = '''
import base64
import json
import os
import uuid

import boto3

_out = boto3.client("sqs")


def handler(event, context):
    ns = [json.loads(base64.b64decode(r["kinesis"]["data"]))["n"] for r in event.get("Records", [])]
    bad = int(os.environ["POISON_N"]) in ns
    _out.send_message(QueueUrl=os.environ["TRACE_URL"],
                      MessageBody=json.dumps({"run": uuid.uuid4().hex, "ns": ns, "ok": not bad}))
    if bad:
        raise ValueError("record cannot be processed")
    return {}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _deadline(ctx, cap_s: float, margin_s: float = 90.0) -> float:
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - margin_s))
    return time.monotonic() + cap


def _retry_propagation(fn, code: str, attempts: int = 10):
    """Call ``fn`` until a just-created resource stops being refused with ``code``."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its poller no longer uses role or stream."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    end = time.monotonic() + 150
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"mapping {uuid} still present 150s after its delete")
        time.sleep(2)


def _delete_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kin.get_waiter("stream_not_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _warm(lam, fn: str) -> None:
    """Invoke with no records until the handler's own send succeeds, so its role grant is live."""
    out = {}
    for attempt in range(10):
        out = lam.invoke(FunctionName=fn, Payload=b'{"Records": []}')
        if "FunctionError" not in out:
            return
        time.sleep(min(2.0 * 1.5 ** attempt, 10.0))
    raise AssertionError(f"{fn} kept failing a record-less invoke: {out['Payload'].read()[:300]!r}")


def _drain(sqs, url: str) -> list[dict]:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    msgs = got.get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


@tags("axis:happy-path", "cap:c3", "concern:eventing", "concern:data-plane", "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaKinesisExecutionRole")
def run(ctx) -> None:
    """With BisectBatchOnFunctionError a Kinesis mapping splits a batch its function fails until the
    throwing record is alone, every other record completes, and the on-failure queue receives a
    batch pointer naming that one record only.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-kinesis-batchfailurereporting.html
    """
    lam = ctx.client("lambda")
    kin = ctx.client("kinesis")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-xsvc-bis-")
    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda s=stream: _delete_stream(kin, s), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    queues = {}
    for purpose in ("trace", "discard"):
        qname = ctx.unique_name(f"sim2real-xsvc-bis-{purpose}-")
        url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                                 "AWS.SimpleQueueService.NonExistentQueue"))
        assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), f"queue URL {url!r}"
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", arn), (
            f"queue ARN {arn!r}")
        queues[purpose] = (url, arn)

    role_name = ctx.unique_name("sim2real-xsvc-bis-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "lambda.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), f"role ARN {role_arn!r}"
    managed = "arn:aws:iam::aws:policy/service-role/AWSLambdaKinesisExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.detach_role_policy(RoleName=r, PolicyArn=managed),
                             "NoSuchEntity"))
    send = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                                                    "Resource": [a for _, a in queues.values()]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="send", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="send"),
                             "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-bis-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    env = {"TRACE_URL": queues["trace"][0], "POISON_N": str(_POISON)}
    _retry_propagation(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
        Code={"ZipFile": _zip()}, Timeout=30, Environment={"Variables": env},
        Tags={"sim2real": CHECK}), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    _warm(lam, fn)

    # a new stream's data plane can answer not-found briefly after the control plane reports ACTIVE
    entries = [{"Data": json.dumps({"n": n}).encode(), "PartitionKey": "one"} for n in range(_RECORDS)]
    put = _retry_propagation(lambda: kin.put_records(StreamName=stream, Records=entries),
                             "ResourceNotFoundException")
    assert put["FailedRecordCount"] == 0, f"PutRecords failed {put['FailedRecordCount']!r} record(s)"
    seqs = [r["SequenceNumber"] for r in put["Records"]]
    assert len(seqs) == _RECORDS and all(re.fullmatch(r"[0-9]{1,128}", q) for q in seqs), (
        f"PutRecords sequence numbers {seqs!r}")
    stream_arn = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]
    assert re.fullmatch(rf"arn:[^:]+:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(stream)}",
                        stream_arn), f"stream ARN {stream_arn!r}"

    esm = _retry_propagation(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON", BatchSize=10,
        MaximumBatchingWindowInSeconds=_WINDOW_S, MaximumRetryAttempts=_RETRIES, BisectBatchOnFunctionError=True,
        DestinationConfig={"OnFailure": {"Destination": queues["discard"][1]}}, Tags={"sim2real": CHECK}),
        "InvalidParameterValueException")
    ctx.on_cleanup(lambda u=esm["UUID"]: _delete_mapping(lam, u))
    assert re.fullmatch(_UUID, esm["UUID"]), f"mapping UUID {esm['UUID']!r}"
    assert esm["BisectBatchOnFunctionError"] is True, f"mapping echoes bisect {esm['BisectBatchOnFunctionError']!r}"

    end = _deadline(ctx, 240)
    while lam.get_event_source_mapping(UUID=esm["UUID"])["State"] != "Enabled":
        assert time.monotonic() < end, "mapping never became Enabled"
        time.sleep(2)

    good = set(range(_RECORDS)) - {_POISON}
    runs: dict[str, dict] = {}
    discards: list[dict] = []
    end = _deadline(ctx, 240)
    while True:
        for t in _drain(sqs, queues["trace"][0]):
            if t["ns"]:
                runs[t["run"]] = t
        discards.extend(_drain(sqs, queues["discard"][0]))
        done = {n for t in runs.values() if t["ok"] for n in t["ns"]}
        isolated = any(t["ns"] == [_POISON] for t in runs.values())
        if discards and done >= good and isolated:
            break
        assert time.monotonic() < end, (
            f"no settled outcome: invocations {sorted(tuple(t['ns']) for t in runs.values())!r}, "
            f"{len(discards)} discard(s)")
        time.sleep(1)

    failed = {tuple(t["ns"]) for t in runs.values() if not t["ok"]}
    assert all(_POISON in s for s in failed), f"a batch without the throwing record failed: {sorted(failed)!r}"
    assert any(len(s) > 1 for s in failed), f"no failing batch held more than the throwing record: {sorted(failed)!r}"
    chain = sorted(failed, key=len, reverse=True)
    for wider, narrower in zip(chain, chain[1:]):
        assert len(narrower) < len(wider) and set(narrower) < set(wider), (
            f"failing batches must narrow step by step to the throwing record: {chain!r}")
    assert chain[-1] == (_POISON,), f"the narrowest failing batch is {chain[-1]!r}, expected {(_POISON,)!r}"
    ok_records = {n for t in runs.values() if t["ok"] for n in t["ns"]}
    assert ok_records == good, f"successful invocations carried {sorted(ok_records)!r}, expected {sorted(good)!r}"

    pointers = {(r["KinesisBatchInfo"]["startSequenceNumber"], r["KinesisBatchInfo"]["endSequenceNumber"],
                 r["KinesisBatchInfo"]["batchSize"]) for r in discards}
    want = (seqs[_POISON], seqs[_POISON], 1)
    assert pointers == {want}, (
        f"the discard must point at the throwing record alone; start/end matched "
        f"{[(a == want[0], b == want[1]) for a, b, _ in pointers]!r}, sizes {[s for _, _, s in pointers]!r}")
    for r in discards:
        rc = r["requestContext"]
        assert rc["condition"] == "RetryAttemptsExhausted", f"discard condition {rc['condition']!r}"
        assert rc["functionArn"].endswith(f":function:{fn}"), "the discard names another function"
        assert r["responseContext"]["functionError"] == "Unhandled", (
            f"discard functionError {r['responseContext']['functionError']!r}")
        assert r["KinesisBatchInfo"]["streamArn"] == stream_arn, "the discard names another stream"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
