"""kms-encrypted-filter-withholds-unmatched-records-and-list-redacts-it."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kms-encrypted-filter-withholds-unmatched-records-and-list-redacts-it"
GROUP = "event-filtering"
SERVICES = ["kinesis", "lambda"]

_HANDLER = """
import base64, os, boto3
_out = boto3.client("kinesis")
def handler(event, context):
    for rec in event["Records"]:
        _out.put_record(StreamName=os.environ["SINK"], PartitionKey="copy",
                        Data=base64.b64decode(rec["kinesis"]["data"]))
    return {"copied": len(event["Records"])}
"""

_FILTER = {"Filters": [{"Pattern": json.dumps({"data": {"kind": ["keep"]}})}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, what: str, budget: float, pause: float = 2.0):
    """Poll ``read()`` until ``ok(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)


def _new_stream(ctx, kinesis, prefix: str) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    kinesis.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _remove_stream(kinesis, name), "ResourceNotFoundException"))
    summary = _until(
        lambda: kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", f"stream {name} ACTIVE", 180)
    return name, summary["StreamARN"]


def _remove_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)


def _remove_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the event source mapping was still readable 180 s after its delete")


def _schedule_key_deletion(kms, key_id: str) -> None:
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _listed_mapping(lam, source_arn: str, uuid: str) -> dict:
    """The mapping ``uuid`` as ListEventSourceMappings shows it for the source stream."""
    for page in lam.get_paginator("list_event_source_mappings").paginate(EventSourceArn=source_arn):
        for m in page["EventSourceMappings"]:
            if m["UUID"] == uuid:
                return m
    raise AssertionError("ListEventSourceMappings for the source stream omits the mapping")


def _drain(kinesis, name: str, iterator: str | None, seen: list) -> str:
    """Append every record now readable on the one-shard stream; return the next iterator."""
    if iterator is None:
        shard = kinesis.list_shards(StreamName=name)["Shards"][0]["ShardId"]
        iterator = kinesis.get_shard_iterator(StreamName=name, ShardId=shard,
                                              ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    while True:
        out = kinesis.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(json.loads(r["Data"]) for r in out["Records"])
        iterator = out["NextShardIterator"]
        if not out["Records"] and out.get("MillisBehindLatest", 0) == 0:
            return iterator


@tags("axis:negative-delivery", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A Kinesis mapping whose filter is encrypted with a customer key still drops unmatched
    records, and ListEventSourceMappings shows its FilterCriteria as null while
    GetEventSourceMapping returns it; removing the key makes the list show it again.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    kinesis = ctx.client("kinesis")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")

    key_policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "LambdaDecrypt", "Effect": "Allow",
         "Principal": {"Service": f"lambda.{ctx.region}.amazonaws.com"},
         "Action": "kms:Decrypt", "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
    ]}
    key = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(key_policy),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: _schedule_key_deletion(kms, key["KeyId"]), "NotFoundException"))

    source, source_arn = _new_stream(ctx, kinesis, "sim2real-xsvc-encflt-src-")
    sink, sink_arn = _new_stream(ctx, kinesis, "sim2real-xsvc-encflt-out-")

    role = ctx.unique_name("sim2real-xsvc-encflt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source_arn, "Action": [
            "kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:ListShards",
            "kinesis:GetShardIterator", "kinesis:GetRecords", "kinesis:ListStreams"]},
        {"Effect": "Allow", "Resource": sink_arn, "Action": "kinesis:PutRecord"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="copy", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="copy"),
                             "NoSuchEntity"))

    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    function = ctx.unique_name("sim2real-xsvc-encflt-")
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=function, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": package.getvalue()},
                                Timeout=30, Environment={"Variables": {"SINK": sink}},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is refused as unassumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function),
                             "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=function)["State"],
           lambda s: s == "Active", "function Active", 120)

    delay = 2.0
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=function, EventSourceArn=source_arn, StartingPosition="TRIM_HORIZON",
                BatchSize=10, FilterCriteria=_FILTER, KMSKeyArn=key["Arn"],
                Tags={"sim2real": CHECK})["UUID"]
            break
        except ClientError as exc:
            # The role's stream permissions reach Lambda after IAM propagates them.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    ctx.on_cleanup(_teardown(lambda u=uuid: _remove_mapping(lam, u), "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", uuid), (
        f"CreateEventSourceMapping returned UUID {uuid!r}, not a lowercase hyphenated UUID"
    )

    got = lam.get_event_source_mapping(UUID=uuid)
    assert got.get("FilterCriteria") == _FILTER, (
        f"GetEventSourceMapping returned FilterCriteria {got.get('FilterCriteria')!r}, expected {_FILTER!r}"
    )
    assert got.get("KMSKeyArn") == key["Arn"], "GetEventSourceMapping does not name the filter's key"
    listed = _listed_mapping(lam, source_arn, uuid)
    assert listed.get("FilterCriteria") is None, (
        f"ListEventSourceMappings shows the encrypted filter as {listed.get('FilterCriteria')!r}, not null"
    )

    _until(lambda: lam.get_event_source_mapping(UUID=uuid)["State"], lambda s: s == "Enabled",
           "mapping Enabled", 180)

    marks = {k: ctx.unique_name(f"{k}-") for k in ("first", "dropped", "last")}
    for step, kind in (("first", "keep"), ("dropped", "drop"), ("last", "keep")):
        kinesis.put_record(StreamName=source, PartitionKey="one",
                           Data=json.dumps({"kind": kind, "mark": marks[step]}).encode())

    # One shard, one partition key: once the last record is copied, the earlier dropped one
    # has already been filtered.
    seen: list = []
    iterator = None
    deadline = time.monotonic() + 240
    while not any(r.get("mark") == marks["last"] for r in seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"the sink held {len(seen)} record(s) and never the last kept one")
        iterator = _drain(kinesis, sink, iterator, seen)
        time.sleep(2)
    copied = sorted(r["mark"] for r in seen)
    assert copied == sorted([marks["first"], marks["last"]]), (
        f"the function copied marks {copied!r}; expected only the two kept records"
    )

    lam.update_event_source_mapping(UUID=uuid, KMSKeyArn="")
    _until(lambda: lam.get_event_source_mapping(UUID=uuid), lambda m: m["State"] == "Enabled"
           and not m.get("KMSKeyArn"), "mapping Enabled without a key", 180)
    shown = _until(lambda: _listed_mapping(lam, source_arn, uuid).get("FilterCriteria"),
                   lambda f: f is not None, "the unencrypted filter listed", 60)
    assert shown == _FILTER, f"ListEventSourceMappings shows {shown!r} once unencrypted, expected {_FILTER!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
