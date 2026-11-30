"""kinesis-esm-splits-a-backlog-larger-than-six-mb-into-several-invokes."""
from __future__ import annotations

import io
import json
import textwrap
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-splits-a-backlog-larger-than-six-mb-into-several-invokes"
GROUP = "batching"
SERVICES = ['kinesis', 'lambda']

@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Eight 900 KB records (about 7.2 MB) under BatchSize=100 still all reach the function, in
    more than one invocation, since a batch never exceeds the 6 MB synchronous payload limit.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html
    """
    kin = ctx.client("kinesis")
    src = _stream(ctx)
    wrote = []
    for i in range(8):
        data = (b"%d" % i) * 900_000
        put = _poll(lambda d=data: _try_put(kin, src["name"], d), lambda r: r is not None,
                    timeout_s=_budget_s(ctx, 60), interval_s=1.5, what=f"record {i} accepted under the shard write rate")
        wrote.append(put["SequenceNumber"])
    role = _esm_role(ctx, src)
    fn = _function(ctx, role["arn"], _LOG_HANDLER)
    _mapping(ctx, EventSourceArn=src["arn"], FunctionName=fn["name"], StartingPosition="TRIM_HORIZON",
             BatchSize=100)
    batches = _poll(lambda: _logged_batches(ctx, fn),
                    lambda bs: sum(len(b) for b in bs) >= len(wrote), timeout_s=_budget_s(ctx, 240),
                    interval_s=5, what="all eight records reach the function")
    got = [s for b in batches for s in b]
    assert sorted(got) == sorted(wrote), f"delivered {got!r}, expected exactly {wrote!r}"
    assert len(batches) >= 2, f"about 7.2 MB arrived in {len(batches)} invocation(s): {batches!r}"


def _try_put(kin, name, data):
    """``None`` on the brief post-ACTIVE 404 window or a throttled shard; otherwise the put."""
    try:
        return kin.put_record(StreamName=name, PartitionKey="k", Data=data)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in (
            "ProvisionedThroughputExceededException", "ResourceNotFoundException"):
            return None
        raise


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


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", textwrap.dedent(code))
    return buf.getvalue()


def _function(ctx, role_arn, code, *, env=None, timeout=30) -> dict:
    """A python3.12 function from ``code``, created through the role-propagation window and Active."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-xsvc-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Handler": "index.handler",
              "Role": role_arn, "Code": {"ZipFile": _zip(code)}, "Timeout": timeout,
              "MemorySize": 256, "Tags": {"sim2real": CHECK}}
    if env:
        kwargs["Environment"] = {"Variables": env}

    def create():
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "")):
                return None
            raise

    out = _poll(create, lambda r: r is not None, timeout_s=_budget_s(ctx, 90), interval_s=3,
                what="CreateFunction accepts the fresh execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    conf = _poll(lambda: lam.get_function_configuration(FunctionName=name),
                 lambda c: c.get("State", "Active") in ("Active", "Failed"),
                 timeout_s=_budget_s(ctx, 90), interval_s=1, what=f"function {name} leaves Pending")
    assert conf.get("State", "Active") == "Active", (
        f"function {name} ended {conf.get('State')!r}: {conf.get('StateReason')!r}")
    return {"name": name, "arn": out["FunctionArn"]}


def _mapping(ctx, **kwargs) -> dict:
    """CreateEventSourceMapping through the role-propagation window, then poll it to Enabled."""
    lam = ctx.client("lambda")

    def create():
        try:
            return lam.create_event_source_mapping(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    esm = _poll(create, lambda r: r is not None, timeout_s=_budget_s(ctx, 90), interval_s=3,
                what="CreateEventSourceMapping accepts the fresh execution role")
    uuid = esm["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping_and_wait(lam, uuid))
    _poll(lambda: lam.get_event_source_mapping(UUID=uuid)["State"], lambda s: s == "Enabled",
          timeout_s=_budget_s(ctx, 120), interval_s=2, what=f"mapping {uuid} reaches Enabled")
    return esm


def _delete_mapping_and_wait(lam, uuid, timeout_s=120.0) -> None:
    """Delete the mapping and poll until it is gone: it keeps polling its source while Deleting."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(3)
    raise AssertionError(f"mapping {uuid} still exists {timeout_s:.0f}s after DeleteEventSourceMapping")


_LOG_HANDLER = """\
import json

def handler(event, context):
    print("SIM2REAL-BATCH " + json.dumps([r["kinesis"]["sequenceNumber"] for r in event["Records"]]))
    return {"n": len(event["Records"])}
"""


def _logged_batches(ctx, fn) -> list:
    """The sequence numbers of every invocation's batch, as the function logged them."""
    logs = ctx.client("logs")
    try:
        events = logs.filter_log_events(logGroupName=f"/aws/lambda/{fn['name']}")["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [json.loads(e["message"].split("SIM2REAL-BATCH ", 1)[1])
            for e in events if "SIM2REAL-BATCH " in e["message"]]


def _reap_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _esm_role(ctx, src) -> dict:
    return _service_role(ctx, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary",
                                       "kinesis:GetRecords", "kinesis:GetShardIterator",
                                       "kinesis:ListShards", "kinesis:ListStreams"],
         "Resource": src["arn"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"},
    ])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
