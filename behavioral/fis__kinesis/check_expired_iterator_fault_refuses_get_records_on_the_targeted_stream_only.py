"""expired-iterator-fault-refuses-get-records-on-the-targeted-stream-only."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "expired-iterator-fault-refuses-get-records-on-the-targeted-stream-only"
GROUP = "fault-injection"
SERVICES = ["fis", "kinesis"]

_ACTION = "aws:kinesis:stream-expired-iterator-exception"
_TERMINAL = {"completed", "stopped", "failed", "cancelled"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on failure; only ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline at cap_s, kept 20 s inside the runner's remaining time."""
    return time.monotonic() + max(5.0, min(cap_s, ctx.time_left() - 20.0))


def _new_stream(ctx, kin) -> dict:
    name = ctx.unique_name("sim2real-xsvc-fis-")
    kin.create_stream(StreamName=name, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kin, name), "ResourceNotFoundException"))
    return {"name": name}


def _delete_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kin.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _fresh_records(kin, stream: dict) -> list:
    """One GetRecords call on a new TRIM_HORIZON iterator of the stream's only shard."""
    iterator = kin.get_shard_iterator(
        StreamName=stream["name"], ShardId=stream["shard"], ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    return kin.get_records(ShardIterator=iterator, Limit=100)["Records"]


def _read_until(ctx, kin, stream: dict, data: bytes) -> list:
    """Follow the shard until a record carrying ``data`` is read; the read is bounded."""
    iterator = kin.get_shard_iterator(
        StreamName=stream["name"], ShardId=stream["shard"], ShardIteratorType="TRIM_HORIZON"
    )["ShardIterator"]
    end = _deadline(ctx, 60)
    seen: list = []
    while True:
        out = kin.get_records(ShardIterator=iterator, Limit=100)
        seen.extend(out["Records"])
        if any(r["Data"] == data for r in seen):
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"record {data!r} never read back; read {seen!r}")
        iterator = out["NextShardIterator"]
        time.sleep(1)


def _when_visible(fn):
    """Call ``fn``; a just-ACTIVE stream can briefly read as not found, so retry that alone."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _experiment_status(fis, exp_id: str) -> str:
    return fis.get_experiment(id=exp_id)["experiment"]["state"]["status"]


def _stop_and_settle(fis, exp_id: str) -> None:
    """Stop the experiment unless it already ended, then wait for a terminal state."""
    if _experiment_status(fis, exp_id) not in _TERMINAL:
        try:
            fis.stop_experiment(id=exp_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    end = time.monotonic() + 50
    while _experiment_status(fis, exp_id) not in _TERMINAL:
        if time.monotonic() > end:
            raise AssertionError(f"experiment did not reach a terminal state; it is {_experiment_status(fis, exp_id)!r}")
        time.sleep(2)


def _fis_role(ctx, iam, stream_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-fis-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "fis.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # InjectApiError takes no resource; its condition keys pin it to this action and stream.
    # FIS resolves the stream target through DescribeStreamSummary before it injects.
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "kinesis:InjectApiError", "Resource": "*",
         "Condition": {"ForAllValues:StringEquals": {
             "kinesis:FisActionId": [_ACTION], "kinesis:FisTargetArns": [stream_arn]}}},
        {"Effect": "Allow", "Action": "kinesis:DescribeStreamSummary", "Resource": stream_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="inject", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inject"), "NoSuchEntity"))
    return arn


def _start(ctx, fis, template_id: str) -> str:
    """StartExperiment, retried only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return fis.start_experiment(
                clientToken=ctx.unique_name("start-"), experimentTemplateId=template_id,
                tags={"sim2real": CHECK},
            )["experiment"]["id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:fis-active-experiment-quota")
def run(ctx) -> None:
    """While an expired-iterator fault runs on one stream, GetRecords on that stream is refused
    with ExpiredIteratorException, an untargeted stream still serves, and reads recover after it.

    Reference: https://docs.aws.amazon.com/fis/latest/userguide/fis-actions-reference.html
    Reference: https://docs.aws.amazon.com/streams/latest/dev/kinesis-fis-expired-iterator.html
    """
    kin = ctx.client("kinesis")
    iam = ctx.client("iam")
    fis = ctx.client("fis")

    target = _new_stream(ctx, kin)
    control = _new_stream(ctx, kin)
    for stream in (target, control):
        kin.get_waiter("stream_exists").wait(
            StreamName=stream["name"], WaiterConfig={"Delay": 2, "MaxAttempts": 25})
        described = kin.describe_stream(StreamName=stream["name"])["StreamDescription"]
        stream["arn"] = described["StreamARN"]
        stream["shard"] = described["Shards"][0]["ShardId"]
        stream["data"] = ctx.unique_name("payload-").encode()
        _when_visible(lambda s=stream: kin.put_record(
            StreamName=s["name"], Data=s["data"], PartitionKey="p"))
        _read_until(ctx, kin, stream, stream["data"])

    role_arn = _fis_role(ctx, iam, target["arn"])
    template_id = fis.create_experiment_template(
        clientToken=ctx.unique_name("tmpl-"), description="sim2real expired iterator",
        roleArn=role_arn, stopConditions=[{"source": "none"}], tags={"sim2real": CHECK},
        targets={"Streams": {"resourceType": "aws:kinesis:stream",
                             "resourceArns": [target["arn"]], "selectionMode": "ALL"}},
        actions={"expire": {"actionId": _ACTION,
                            "parameters": {"duration": "PT1M", "percentage": "100"},
                            "targets": {"KinesisStreams": "Streams"}}},
    )["experimentTemplate"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: fis.delete_experiment_template(id=template_id), "ResourceNotFoundException"))

    exp_id = _start(ctx, fis, template_id)
    ctx.on_cleanup(lambda: _stop_and_settle(fis, exp_id))

    # The fault becomes live some seconds after the experiment starts; poll for it.
    end = _deadline(ctx, 150)
    refused = None
    while refused is None:
        try:
            _fresh_records(kin, target)
        except ClientError as exc:
            refused = exc
            break
        status = _experiment_status(fis, exp_id)
        if status in _TERMINAL or time.monotonic() > end:
            raise AssertionError(f"GetRecords on the targeted stream was never refused; experiment is {status!r}")
        time.sleep(2)
    err = refused.response["Error"]
    assert refused.operation_name == "GetRecords", (
        f"the fault refused {refused.operation_name!r}; a new shard iterator must still be issued")
    assert err["Code"] == "ExpiredIteratorException", f"the injected refusal was {err!r}"
    assert err["Message"] == "Iterator expired.", f"the injected refusal said {err['Message']!r}"
    assert refused.response["ResponseMetadata"]["HTTPStatusCode"] == 400, (
        f"the injected refusal carried HTTP {refused.response['ResponseMetadata']['HTTPStatusCode']!r}")

    untouched = _fresh_records(kin, control)
    assert [r["Data"] for r in untouched] == [control["data"]], (
        f"the untargeted stream served {untouched!r} while the fault ran")

    end = _deadline(ctx, 150)
    while (status := _experiment_status(fis, exp_id)) not in _TERMINAL:
        if time.monotonic() > end:
            raise AssertionError(f"experiment never ended; it is {status!r}")
        time.sleep(2)
    assert status == "completed", f"the experiment ended {status!r}, not 'completed'"

    end = _deadline(ctx, 60)
    while True:
        try:
            recovered = _fresh_records(kin, target)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ExpiredIteratorException" or time.monotonic() > end:
                raise
            time.sleep(2)
    assert [r["Data"] for r in recovered] == [target["data"]], (
        f"after the experiment the targeted stream served {recovered!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
