"""function-runtime-lines-reach-a-kinesis-subscription-on-its-group."""
from __future__ import annotations

import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-runtime-lines-reach-a-kinesis-subscription-on-its-group"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "lambda", "logs"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_MEMORY_MB = 256
_HANDLER = (
    "def handler(event, context):\n"
    "    print('beacon ' + event['beacon'])\n"
    "    return {'seen': event['beacon']}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _drop_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("beacon.py", _HANDLER)
    return buf.getvalue()


def _with_role_retry(call, code: str):
    """Run ``call`` until a just-created role is usable; ``code`` is the refusal while it is not."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # IAM propagation exposes no pollable condition


def _role(ctx, iam, name: str, principal: str, condition: dict | None = None) -> str:
    stmt = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [stmt]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _data_messages(kinesis, iterator: str, rid: str, *, budget_s: float = 180.0) -> list[dict]:
    """Decoded DATA_MESSAGE envelopes, read until one carries the REPORT line for ``rid``."""
    envelopes: list[dict] = []
    deadline = time.monotonic() + budget_s
    while True:
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        iterator = out["NextShardIterator"]
        for record in out["Records"]:
            env = json.loads(gzip.decompress(record["Data"]))
            if env.get("messageType") == "DATA_MESSAGE":
                envelopes.append(env)
        texts = [e["message"] for env in envelopes for e in env["logEvents"]]
        if any(f"REPORT RequestId: {rid}" in t for t in texts):
            return envelopes
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no REPORT line for the invocation reached the stream; {len(texts)} lines read")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "concern:eventing",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """The runtime's START, END and REPORT lines for an invocation and the handler's own output
    travel from /aws/lambda/<name> through a subscription filter to a Kinesis stream intact.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    fn = ctx.unique_name("sim2real-xsvc-ks-")
    group = f"/aws/lambda/{fn}"
    stream = ctx.unique_name("sim2real-xsvc-ks-")
    filter_name = ctx.unique_name("sim2real-xsvc-ks-filter-")

    exec_role = ctx.unique_name("sim2real-xsvc-ks-exec-")
    exec_arn = _role(ctx, iam, exec_role, "lambda.amazonaws.com")
    iam.attach_role_policy(RoleName=exec_role, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=exec_role, PolicyArn=_BASIC_POLICY),
        "NoSuchEntity"))

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kinesis, stream), "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]

    feed_role = ctx.unique_name("sim2real-xsvc-ks-feed-")
    source = {"ArnLike": {"aws:SourceArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:*"}}
    feed_arn = _role(ctx, iam, feed_role, "logs.amazonaws.com", source)
    iam.put_role_policy(RoleName=feed_role, PolicyName="put-record", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=feed_role, PolicyName="put-record"),
        "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    _with_role_retry(lambda: logs.put_subscription_filter(
        logGroupName=group, filterName=filter_name, filterPattern="",
        destinationArn=stream_arn, roleArn=feed_arn,
    ), "InvalidParameterException")
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException"))

    _with_role_retry(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=exec_arn, Handler="beacon.handler",
        Code={"ZipFile": _zip()}, Timeout=10, MemorySize=_MEMORY_MB, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]

    beacon = ctx.unique_name("b-")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"beacon": beacon}))
    assert "FunctionError" not in resp, f"invoke raised {resp.get('FunctionError')!r}"
    rid = resp["ResponseMetadata"]["RequestId"]

    envelopes = _data_messages(kinesis, iterator, rid)
    groups = {env["logGroup"] for env in envelopes}
    assert groups == {group}, f"envelopes named log groups {sorted(groups)!r}, not {group!r}"
    owners = {env["owner"] for env in envelopes}
    assert owners == {ctx.account}, f"envelopes carried {len(owners)} owner value(s) not ours"
    filters = {name for env in envelopes for name in env["subscriptionFilters"]}
    assert filters == {filter_name}, f"envelopes named filters {sorted(filters)!r}"

    texts = [e["message"] for env in envelopes for e in env["logEvents"]]
    for prefix in ("START", "END", "REPORT"):
        hits = [t for t in texts if t.startswith(f"{prefix} RequestId: {rid}")]
        assert len(hits) == 1, f"expected one {prefix} line for the invocation, got {hits!r}"
    report = next(t for t in texts if t.startswith(f"REPORT RequestId: {rid}"))
    assert f"Memory Size: {_MEMORY_MB} MB" in report, (
        f"REPORT does not state the configured memory size: {report!r}"
    )
    assert any(f"beacon {beacon}" in t for t in texts), (
        f"the handler's output line did not reach the stream; got {texts!r}"
    )

    streams = {env["logStream"] for env in envelopes if any(
        rid in e["message"] for e in env["logEvents"])}
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    known = {s["logStreamName"] for page in pages for s in page["logStreams"]}
    assert streams and streams <= known, (
        f"envelope log streams {sorted(streams)!r} are not streams of the group {sorted(known)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
