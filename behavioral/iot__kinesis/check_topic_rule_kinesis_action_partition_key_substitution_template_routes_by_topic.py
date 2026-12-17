"""topic-rule-kinesis-action-partition-key-substitution-template-routes-by-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-rule-kinesis-action-partition-key-substitution-template-routes-by-topic"
GROUP = "rule-actions"
SERVICES = ['iot', 'kinesis']

def _delete_topic_rule_checked(iot, **kwargs) -> None:
    """DeleteTopicRule; its UnauthorizedException counts as done only once ListTopicRules stops
    listing the rule, read again for up to 10 s since the listing can lag a delete."""
    try:
        iot.delete_topic_rule(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "UnauthorizedException":
            raise
        deadline = time.monotonic() + 10
        while True:
            names, token = set(), None
            try:
                while True:
                    page = iot.list_topic_rules(**({"nextToken": token} if token else {}))
                    names.update(r.get("ruleName") for r in page.get("rules", []))
                    token = page.get("nextToken")
                    if not token:
                        break
            except Exception:
                raise exc
            if kwargs["ruleName"] not in names:
                return
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A kinesis rule action whose partitionKey is the template ${topic(3)} writes each published
    message under the third topic level, a different key per device.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/kinesis-rule-action.html
    """
    iot = ctx.client("iot")
    data = ctx.client("iot-data")
    kin = ctx.client("kinesis")
    stream = _stream(ctx)
    role = _service_role(ctx, "iot.amazonaws.com", [
        {"Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream["arn"]}])
    root = ctx.unique_name("sim2real-iotkin-")
    rule = ctx.unique_name("sim2real_iot_kin_").replace("-", "_")
    payload = {"sql": f"SELECT * FROM '{root}/devices/+'", "awsIotSqlVersion": "2016-03-23",
               "ruleDisabled": False,
               "actions": [{"kinesis": {"roleArn": role["arn"], "streamName": stream["name"],
                                        "partitionKey": "${topic(3)}"}}]}
    _poll(lambda: _create_rule(iot, rule, payload), lambda ok: ok, timeout_s=90, interval_s=5,
          what="CreateTopicRule accepts the fresh role")
    ctx.on_cleanup(_teardown(lambda: _delete_topic_rule_checked(iot, ruleName=rule),
                             "ResourceNotFoundException"))
    devices = ["device-a", "device-b"]

    def landed():
        for dev in devices:
            data.publish(topic=f"{root}/devices/{dev}", qos=1,
                         payload=json.dumps({"device": dev, "root": root}).encode())
        time.sleep(2)
        return {json.loads(r["Data"])["device"]: r["PartitionKey"]
                for r in _all_records(kin, stream["name"]) if root.encode() in r["Data"]}

    # Each probe takes a few seconds, so the bound leaves 10 s of the run for its own message.
    got = _poll(landed, lambda g: set(g) == set(devices), timeout_s=max(1.0, _capped(ctx, 180.0) - 10),
                interval_s=1,
                what="a record per device reaches the stream")
    assert got == {d: d for d in devices}, f"records were keyed {got!r}, expected each device's topic level"


def _capped(ctx, budget_s: float) -> float:
    """The wait bound, capped by the run's remaining time so a wait fails with its own message."""
    left = ctx.time_left()
    return budget_s if left is None else min(budget_s, left)


def _create_rule(iot, rule, payload) -> bool:
    try:
        iot.create_topic_rule(ruleName=rule, topicRulePayload=payload, tags=f"sim2real={CHECK}")
        return True
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRequestException":
            return False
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
        time.sleep(interval_s)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
