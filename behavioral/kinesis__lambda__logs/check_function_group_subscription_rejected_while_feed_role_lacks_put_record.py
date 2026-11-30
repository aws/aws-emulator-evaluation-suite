"""function-group-subscription-rejected-while-feed-role-lacks-put-record."""
from __future__ import annotations

import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-group-subscription-rejected-while-feed-role-lacks-put-record"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "lambda", "logs"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = (
    "def handler(event, context):\n"
    "    print('ping ' + event['ping'])\n"
    "    return 'pong'\n"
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


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ping.py", _HANDLER)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the subscription filter to be refused; it returned {result!r}")


def _retry_while(call, code: str):
    """Run ``call``, retrying while IAM has not yet propagated a new role or grant."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # IAM propagation offers nothing to poll


def _filter_names(logs, group: str) -> set[str]:
    pages = logs.get_paginator("describe_subscription_filters").paginate(logGroupName=group)
    return {f["filterName"] for page in pages for f in page["subscriptionFilters"]}


def _stream_lines(kinesis, iterator: str, needle: str, *, budget_s: float = 180.0) -> list[str]:
    """Log lines read off the shard until one contains ``needle``."""
    lines: list[str] = []
    deadline = time.monotonic() + budget_s
    while True:
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        iterator = out["NextShardIterator"]
        for record in out["Records"]:
            env = json.loads(gzip.decompress(record["Data"]))
            if env.get("messageType") == "DATA_MESSAGE":
                lines.extend(e["message"] for e in env["logEvents"])
        if any(needle in line for line in lines):
            return lines
        if time.monotonic() > deadline:
            raise AssertionError(f"{needle!r} never reached the stream; {len(lines)} lines read")
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:eventing",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A subscription filter on a function's log group is refused while the role CloudWatch Logs
    assumes cannot PutRecord to the stream, and is accepted and delivers once that is granted.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    fn = ctx.unique_name("sim2real-xsvc-kp-")
    group = f"/aws/lambda/{fn}"
    stream = ctx.unique_name("sim2real-xsvc-kp-")
    filter_name = ctx.unique_name("sim2real-xsvc-kp-sub-")

    feed = ctx.unique_name("sim2real-xsvc-kp-feed-")
    feed_arn = iam.create_role(
        RoleName=feed, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"ArnLike": {
                "aws:SourceArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:*"}}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=feed), "NoSuchEntity"))

    kinesis.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def subscribe():
        return logs.put_subscription_filter(
            logGroupName=group, filterName=filter_name, filterPattern="",
            destinationArn=stream_arn, roleArn=feed_arn,
        )

    code, message = _refusal(subscribe)
    expected = ("Could not deliver test message to specified Kinesis stream. "
                "Check if the given Kinesis stream is in ACTIVE state.")
    assert (code, message) == ("InvalidParameterException", expected), (
        f"the filter was refused with {(code, message)!r}"
    )
    attached = _filter_names(logs, group)
    assert filter_name not in attached, f"the refused filter is attached: {sorted(attached)!r}"

    iam.put_role_policy(RoleName=feed, PolicyName="feed-stream", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=feed, PolicyName="feed-stream"), "NoSuchEntity"))
    _retry_while(subscribe, "InvalidParameterException")
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName=filter_name),
        "ResourceNotFoundException"))
    attached = _filter_names(logs, group)
    assert attached == {filter_name}, f"after the grant the group has filters {sorted(attached)!r}"

    runner = ctx.unique_name("sim2real-xsvc-kp-exec-")
    runner_arn = iam.create_role(
        RoleName=runner, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runner), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=runner, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=runner, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    _retry_while(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=runner_arn, Handler="ping.handler",
        Code={"ZipFile": _code_zip()}, Timeout=10, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    ping = ctx.unique_name("p-")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"ping": ping}))
    assert "FunctionError" not in resp, f"invoke raised {resp.get('FunctionError')!r}"
    lines = _stream_lines(kinesis, iterator, f"ping {ping}")
    assert any(line.startswith("REPORT RequestId: ") for line in lines), (
        f"the granted subscription delivered no REPORT line: {lines!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
