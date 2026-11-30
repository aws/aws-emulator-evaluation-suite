"""infrequent-access-log-group-refuses-a-subscription-filter."""
from __future__ import annotations

import gzip
import json
import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infrequent-access-log-group-refuses-a-subscription-filter"
GROUP = "log-classes"
SERVICES = ['iam', 'kinesis', 'logs']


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


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, description: str):
    """Bounded retry on an observable condition. RAISES on timeout, never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not observed within {timeout_s}s; last saw {last!r}")


def _make_group(ctx, logs, prefix: str, **kw) -> str:
    group = ctx.unique_name(prefix)
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK}, **kw)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    return group


def _put_one(logs, group: str, stream: str, message: str) -> None:
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    resp = logs.put_log_events(
        logGroupName=group, logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": message}],
    )
    assert not resp.get("rejectedLogEventsInfo"), f"event rejected: {resp['rejectedLogEventsInfo']!r}"


def _error(fn) -> tuple[str, str]:
    """The (Code, Message) ``fn`` raises. An unexpected success raises too, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _try(fn) -> bool:
    """True once fn() succeeds; swallows only the documented IAM-propagation test-message refusal."""
    try:
        fn()
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidParameterException" and "test message" in exc.response["Error"].get("Message", ""):
            return False
        raise


def _kinesis_messages(kinesis, stream: str, shard_id: str, state: dict) -> list:
    """Every DATA_MESSAGE delivered to ``stream`` so far, as ``{logGroup, message}``; advances ``state['iterator']``."""
    if state.get("iterator") is None:
        state["iterator"] = kinesis.get_shard_iterator(
            StreamName=stream, ShardId=shard_id, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    resp = kinesis.get_records(ShardIterator=state["iterator"], Limit=1000)
    state["iterator"] = resp.get("NextShardIterator")
    for record in resp["Records"]:
        payload = json.loads(gzip.decompress(record["Data"]))
        if payload.get("messageType") != "DATA_MESSAGE":
            continue
        for event in payload.get("logEvents", []):
            state["seen"].append({"logGroup": payload.get("logGroup"), "message": event.get("message")})
    return state["seen"]


_STANDARD_ONLY = ("ValidationException", "This operation is only supported on the Standard log class.")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutSubscriptionFilter on an INFREQUENT_ACCESS log group is refused and delivers nothing to
    the destination, while the identical filter on a STANDARD twin delivers its events there."""
    logs = ctx.client("logs")
    kinesis = ctx.client("kinesis")
    iam = ctx.client("iam")
    stream = ctx.unique_name("sim2real-behav-iasub-")
    kinesis.create_stream(StreamName=stream, ShardCount=1)
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    _poll_until(lambda: kinesis.describe_stream(StreamName=stream)["StreamDescription"],
                lambda d: d["StreamStatus"] == "ACTIVE", timeout_s=180.0, interval_s=2.0,
                description=f"stream {stream} ACTIVE")
    description = kinesis.describe_stream(StreamName=stream)["StreamDescription"]
    arn = description["StreamARN"]
    shard_id = description["Shards"][0]["ShardId"]
    role_name = ctx.unique_name("sim2real-behav-iasub-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "logs.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="put", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="put"), "NoSuchEntity"))

    standard = _make_group(ctx, logs, "sim2real-behav-iasub-std-")
    put = lambda g: logs.put_subscription_filter(logGroupName=g, filterName="f", filterPattern="",
                                                 destinationArn=arn, roleArn=role)
    _poll_until(lambda: _try(lambda: put(standard)), lambda ok: ok, timeout_s=90.0, interval_s=3.0,
                description="control: subscription filter accepted on the STANDARD log group")

    kinesis_state = {"iterator": None, "seen": []}
    std_tag = ctx.unique_name("sim2real-behav-iasub-tag-std-")
    start = time.monotonic()
    _put_one(logs, standard, "s", std_tag)
    _poll_until(lambda: _kinesis_messages(kinesis, stream, shard_id, kinesis_state),
                lambda msgs: any(m["logGroup"] == standard and m["message"] == std_tag for m in msgs),
                timeout_s=120.0, interval_s=3.0,
                description=f"the STANDARD group's subscription filter delivers {std_tag!r} to Kinesis")
    latency_s = time.monotonic() - start

    ia = _make_group(ctx, logs, "sim2real-behav-iasub-ia-", logGroupClass="INFREQUENT_ACCESS")
    got = _error(lambda: put(ia))
    assert got == _STANDARD_ONLY, (
        f"PutSubscriptionFilter on an INFREQUENT_ACCESS group returned {got!r}, expected {_STANDARD_ONLY!r}"
    )

    ia_tag = ctx.unique_name("sim2real-behav-iasub-tag-ia-")
    _put_one(logs, ia, "s", ia_tag)
    window_s = max(3.0 * latency_s, 60.0)
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        _kinesis_messages(kinesis, stream, shard_id, kinesis_state)
        time.sleep(3.0)
    delivered = [m for m in kinesis_state["seen"] if m["logGroup"] == ia]
    assert delivered == [], (
        f"the refused subscription filter still delivered {delivered!r} to Kinesis within "
        f"{window_s:.0f}s (>= 3x the STANDARD control's {latency_s:.0f}s delivery latency)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
