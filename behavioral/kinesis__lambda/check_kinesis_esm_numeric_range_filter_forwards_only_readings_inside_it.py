"""kinesis-esm-numeric-range-filter-forwards-only-readings-inside-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-numeric-range-filter-forwards-only-readings-inside-it"
GROUP = "event-filtering"
SERVICES = ["kinesis", "lambda"]

# Each record's data as raw JSON text, and whether the numeric range [10, 20) lets it through.
_RECORDS = [
    ("at-lower", '{"label": "at-lower", "reading": 10}', True),
    ("inside", '{"label": "inside", "reading": 15.5}', True),
    ("at-upper", '{"label": "at-upper", "reading": 20}', False),
    ("below", '{"label": "below", "reading": 9.5}', False),
    ("near-upper", '{"label": "near-upper", "reading": 19.999}', True),
    ("exponent", '{"label": "exponent", "reading": 1.2e1}', True),
    ("negative", '{"label": "negative", "reading": -15}', False),
    ("as-text", '{"label": "as-text", "reading": "15"}', False),
    ("absent", '{"label": "absent", "level": 15}', False),
    ("not-json", "label=not-json reading=15", False),
]
_FIRST = '{"label": "first", "reading": 11}'
_LAST = '{"label": "last", "reading": 12}'

_PATTERN = {"data": {"reading": [{"numeric": [">=", 10, "<", 20]}]}}

_HANDLER = """
import base64
import os
import boto3

relay = boto3.client("kinesis")


def handler(event, context):
    for rec in event["Records"]:
        relay.put_record(StreamName=os.environ["RELAY"], PartitionKey="relay",
                         Data=base64.b64decode(rec["kinesis"]["data"]))
    return {"records": len(event["Records"])}
"""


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 30.0) -> None:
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


def _until(ctx, read, ok, label: str, limit_s: float = 120.0, step_s: float = 2.0):
    """Read until ``ok(value)``, bounded by ``limit_s`` and the time the runner leaves."""
    left = ctx.time_left()
    budget = min(limit_s, left - 20) if left is not None else limit_s
    end = time.monotonic() + max(budget, 5.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"gave up waiting for {label}; last read {value!r}")
        time.sleep(step_s)


def _streams(ctx, kin, prefixes) -> list:
    """One-shard streams of ours, created together and waited ACTIVE, each delete registered."""
    made = []
    for prefix in prefixes:
        name = ctx.unique_name(prefix)
        kin.create_stream(StreamName=name, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"})
        ctx.on_cleanup(_teardown(
            lambda n=name: kin.delete_stream(StreamName=n, EnforceConsumerDeletion=True),
            "ResourceNotFoundException"))
        made.append(name)
    out = []
    for name in made:
        kin.get_waiter("stream_exists").wait(StreamName=name,
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 60})
        kin.add_tags_to_stream(StreamName=name, Tags={"sim2real": CHECK})
        arn = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]
        out.append({"name": name, "arn": arn})
    return out


def _function_role(ctx, iam, source: dict, relay: dict) -> str:
    """A role that reads the source stream and writes the relay stream, with no logs: grant."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": source["arn"],
         "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                    "kinesis:GetRecords", "kinesis:GetShardIterator", "kinesis:ListShards"]},
        {"Effect": "Allow", "Resource": "*", "Action": "kinesis:ListStreams"},
        {"Effect": "Allow", "Resource": relay["arn"], "Action": "kinesis:PutRecord"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="stream-relay", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-relay"), "NoSuchEntity"))
    return arn


def _code() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", _HANDLER)
    return out.getvalue()


def _create_function(ctx, lam, logs, role_arn: str, relay: dict) -> str:
    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="main.handler", Role=role_arn,
                Code={"ZipFile": _code()}, Timeout=30, MemorySize=128,
                Environment={"Variables": {"RELAY": relay["name"]}}, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _remove_mapping(ctx, lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so the function and role outlive it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def state():
        try:
            return lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _until(ctx, state, lambda s: s is None, f"mapping {uuid} to be deleted", limit_s=90)


def _create_mapping(ctx, lam, fn: str, stream_arn: str) -> str:
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="TRIM_HORIZON",
                BatchSize=10, FilterCriteria={"Filters": [{"Pattern": json.dumps(_PATTERN)}]},
            )["UUID"]
            break
        except ClientError as exc:
            # The stream permissions of a fresh role reach Lambda only after IAM propagation.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _remove_mapping(ctx, lam, uuid))
    _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
           lambda s: s == "Enabled", f"mapping {uuid} to be Enabled")
    return uuid


def _relayed(kin, relay: dict) -> list:
    """The label of every record the function wrote to the one-shard relay stream, in order."""
    shard = kin.list_shards(StreamName=relay["name"])["Shards"][0]["ShardId"]
    it = kin.get_shard_iterator(StreamName=relay["name"], ShardId=shard,
                                ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    labels = []
    while it:
        page = kin.get_records(ShardIterator=it, Limit=100)
        for rec in page["Records"]:
            raw = rec["Data"].decode()
            labels.append(json.loads(raw)["label"] if raw.startswith("{") else raw)
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            break
        it = page.get("NextShardIterator")
    return labels


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A stream mapping filtered on numeric [">=", 10, "<", 20] invokes for readings in that range,
    the lower bound and an exponent form included, and never for the upper bound, a reading below
    it, a numeric string, an absent field or non-JSON data.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-kinesis-filtering.html
    """
    kin = ctx.client("kinesis")
    lam = ctx.client("lambda")
    source, relay = _streams(ctx, kin, ["sim2real-xsvc-src-", "sim2real-xsvc-relay-"])
    role_arn = _function_role(ctx, ctx.client("iam"), source, relay)
    fn = _create_function(ctx, lam, ctx.client("logs"), role_arn, relay)
    uuid = _create_mapping(ctx, lam, fn, source["arn"])

    def put(data: str) -> None:
        kin.put_record(StreamName=source["name"], PartitionKey="readings", Data=data.encode())

    # A first matching record brings the mapping's poller up before the graded ones are written.
    put(_FIRST)
    _until(ctx, lambda: _relayed(kin, relay), lambda got: "first" in got,
           "the first matching record to reach the function", limit_s=180)

    for _, data, _ in _RECORDS:
        put(data)
    put_last = time.monotonic()
    put(_LAST)
    labels = _until(ctx, lambda: _relayed(kin, relay), lambda got: "last" in got,
                    "the last matching record to reach the function", limit_s=120)
    latency = time.monotonic() - put_last
    # The shard is read in order, so the last record arriving means every earlier one was judged;
    # the read stays open a little longer so a late unmatched record is still seen and quoted.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        time.sleep(2)
        labels = _relayed(kin, relay)

    leaked = sorted({label for label, _, keep in _RECORDS if not keep} & set(labels))
    assert leaked == [], f"records outside the numeric range reached the function: {leaked!r}"
    want = {label for label, _, keep in _RECORDS if keep} | {"first", "last"}
    assert set(labels) == want, (
        f"the function received {sorted(set(labels))!r}; the numeric range allows {sorted(want)!r}"
    )
    _remove_mapping(ctx, lam, uuid)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
