"""sdk-put-record-task-partition-key-over-256-characters-rejected-while-256-is-written."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-put-record-task-partition-key-over-256-characters-rejected-while-256-is-written"
GROUP = "sdk-integration"
SERVICES = ["kinesis", "stepfunctions"]

_KEY_LIMIT = 256
# An express state machine stays DELETING for a minute or more before it stops describing.
_DELETE_WAIT_S = 420


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo``; anything but the resource's own not-found codes is raised."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _flow() -> str:
    """PutRecord whose partition key comes from input; every failure is caught with its name."""
    return json.dumps({
        "StartAt": "Append",
        "States": {
            "Append": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:kinesis:putRecord",
                "Parameters": {"StreamName.$": "$.stream", "PartitionKey.$": "$.pk",
                               "Data.$": "$.body"},
                "ResultSelector": {"seq.$": "$.SequenceNumber", "shard.$": "$.ShardId"},
                "ResultPath": "$.appended",
                "Catch": [{"ErrorEquals": ["States.ALL"], "ResultPath": "$.failure", "Next": "Failed"}],
                "Next": "Appended",
            },
            "Appended": {"Type": "Pass", "Result": "appended", "ResultPath": "$.state", "End": True},
            "Failed": {"Type": "Pass", "Result": "failed", "ResultPath": "$.state", "End": True},
        },
    })


def _delete_flow(sfn, arn: str) -> None:
    """Delete the workflow and read until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _DELETE_WAIT_S
    nap = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the workflow still describes {_DELETE_WAIT_S} s after its delete")
        time.sleep(nap)
        nap = min(nap * 1.5, 10.0)


def _append(sfn, machine: str, stream: str, pk: str, body: str) -> dict:
    for attempt in range(8):
        res = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(
            {"stream": stream, "pk": pk, "body": body}))
        assert res["status"] == "SUCCEEDED", (
            f"both states end in a Pass state, yet the execution ended {res['status']!r}: "
            f"{res.get('error')!r} {res.get('cause')!r}")
        got = json.loads(res["output"])
        # States.TaskFailed means the role was not assumable yet; IAM propagation has no signal.
        if got.get("failure", {}).get("Error") != "States.TaskFailed" or attempt == 7:
            return got
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _shard_records(kin, stream: str) -> list[tuple[str, bytes]]:
    """Every (partition key, data) on the stream's one shard, read from its trim horizon."""
    shard = kin.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    it = kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
    found: list[tuple[str, bytes]] = []
    for _ in range(15):
        page = kin.get_records(ShardIterator=it, Limit=100)
        found += [(r["PartitionKey"], r["Data"]) for r in page["Records"]]
        if not page["Records"] and page.get("MillisBehindLatest", 0) == 0:
            return found
        it = page["NextShardIterator"]
        time.sleep(1)
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A workflow's Kinesis PutRecord task with a 257-character partition key fails as
    Kinesis.ValidationException and writes nothing, while the same task with a key at the
    256-character limit lands one record on the stream.

    Reference: https://docs.aws.amazon.com/kinesis/latest/APIReference/API_PutRecord.html
    """
    kin = ctx.client("kinesis")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-kpk-")
    stream = f"{base}-s"
    at_limit = "k" * _KEY_LIMIT
    past_limit = "k" * (_KEY_LIMIT + 1)

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="append-own-stream", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord",
            "Resource": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{stream}"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName="append-own-stream"), "NoSuchEntity"))

    kin.create_stream(StreamName=stream, ShardCount=1,
                      StreamModeDetails={"StreamMode": "PROVISIONED"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
                             "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=base, definition=_flow(), roleArn=role, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # a new role becomes assumable with no signal to poll
    ctx.on_cleanup(_teardown(lambda m=machine: _delete_flow(sfn, m), "StateMachineDoesNotExist"))

    # Positive control: a key exactly at the limit is accepted once the grant is in effect.
    ok: dict = {}
    for attempt in range(8):
        ok = _append(sfn, machine, stream, at_limit, "body at the limit")
        if ok["state"] == "appended":
            break
        time.sleep(min(2 ** attempt, 10))  # the inline grant propagates with no signal to poll
    assert ok["state"] == "appended", f"the 256-character key failed: {ok.get('failure')!r}"

    over = _append(sfn, machine, stream, past_limit, "body past the limit")
    assert over["state"] == "failed", f"the 257-character key was appended: {over.get('appended')!r}"
    assert over["failure"]["Error"] == "Kinesis.ValidationException", (
        f"the 257-character key failed as {over['failure']['Error']!r}")
    lead = over["failure"]["Cause"].split(" (Service:")[0]
    expected = (f"1 validation error detected: Value '{past_limit}' at 'partitionKey' failed to "
                f"satisfy constraint: Member must have length less than or equal to {_KEY_LIMIT}")
    assert lead == expected, f"the caught cause starts {lead!r}"

    records = _shard_records(kin, stream)
    assert records == [(at_limit, b"body at the limit")], (
        f"the stream holds {[(len(k), d) for k, d in records]!r} (key length, data); "
        "only the record keyed at the limit was expected")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
