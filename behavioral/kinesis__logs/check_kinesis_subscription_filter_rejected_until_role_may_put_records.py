"""kinesis-subscription-filter-rejected-until-role-may-put-records."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-subscription-filter-rejected-until-role-may-put-records"
GROUP = "subscription-delivery"
SERVICES = ["kinesis", "logs"]

_COPIES = 4
_LINE = "identical payload line"


def _teardown(undo, *gone: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name)
    kin.get_waiter("stream_not_exists").wait(StreamName=name,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 27})


def _filters(logs, group: str) -> list:
    pages = logs.get_paginator("describe_subscription_filters").paginate(logGroupName=group)
    return [f["filterName"] for page in pages for f in page["subscriptionFilters"]]


def _data_messages(kin, iterator: str, want: int) -> list:
    """DATA_MESSAGE envelopes read from ``iterator`` until ``want`` log events have arrived."""
    envelopes, events = [], 0
    deadline = time.monotonic() + 150
    while events < want:
        assert time.monotonic() < deadline, f"{events} of {want} log events reached the stream in 150s"
        out = kin.get_records(ShardIterator=iterator, Limit=100)
        iterator = out["NextShardIterator"]
        for rec in out["Records"]:
            env = json.loads(gzip.decompress(rec["Data"]))
            if env["messageType"] == "DATA_MESSAGE":
                envelopes.append(env)
                events += len(env["logEvents"])
        if events < want:
            time.sleep(3)
    return envelopes


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A Kinesis subscription filter is refused while its role may not put records, and creates
    nothing; once the role may, identical log events reach the stream each with its own id.
    """
    kin = ctx.client("kinesis")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-xsvc-sfk-")
    group = ctx.unique_name("sim2real-xsvc-sfk-")
    filter_name = ctx.unique_name("sim2real-xsvc-sfk-")
    role = ctx.unique_name("sim2real-xsvc-sfk-")

    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _drop_stream(kin, stream), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=stream,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    summary = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    stream_arn = summary["StreamARN"]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="source")

    def subscribe():
        return logs.put_subscription_filter(logGroupName=group, filterName=filter_name,
                                            filterPattern="", destinationArn=stream_arn,
                                            roleArn=role_arn)

    got = _refusal(subscribe)
    expected = ("InvalidParameterException",
                "Could not deliver test message to specified Kinesis stream. "
                "Check if the given Kinesis stream is in ACTIVE state.")
    assert got == expected, f"a filter whose role may not put records answered {got!r}, expected {expected!r}"
    listed = _filters(logs, group)
    assert listed == [], f"the refused filter left subscription filters {listed!r}"

    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="put-to-stream", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-to-stream"),
                             "NoSuchEntity"))
    # The grant becomes usable only after IAM propagates; until then the same refusal comes back.
    for attempt in range(10):
        try:
            subscribe()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: logs.delete_subscription_filter(logGroupName=group,
                                                                     filterName=filter_name),
                             "ResourceNotFoundException"))
    listed = _filters(logs, group)
    assert listed == [filter_name], f"subscription filters after the grant: {listed!r}"

    shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    iterator = kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                      ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="source",
                        logEvents=[{"timestamp": stamp, "message": _LINE}] * _COPIES)

    envelopes = _data_messages(kin, iterator, _COPIES)
    delivered = [ev for env in envelopes for ev in env["logEvents"]]
    assert len(delivered) == _COPIES, f"{len(delivered)} log events delivered, expected {_COPIES}"
    ids = [ev["id"] for ev in delivered]
    assert len(set(ids)) == _COPIES, f"{_COPIES} identical events carried {len(set(ids))} distinct ids"
    assert all(i.isdigit() for i in ids), f"event ids are not decimal strings: {ids!r}"
    assert {(ev["timestamp"], ev["message"]) for ev in delivered} == {(stamp, _LINE)}, (
        f"delivered events changed timestamp or text: {delivered!r}")
    for env in envelopes:
        where = (env["logGroup"], env["logStream"], env["subscriptionFilters"], env["owner"])
        assert where == (group, "source", [filter_name], ctx.account), (
            f"envelope names group/stream/filters {where[:3]!r} and an owner of {len(where[3])} chars")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
