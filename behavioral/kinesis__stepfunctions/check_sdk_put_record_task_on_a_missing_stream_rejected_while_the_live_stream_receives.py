"""sdk-put-record-task-on-a-missing-stream-rejected-while-the-live-stream-receives."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-put-record-task-on-a-missing-stream-rejected-while-the-live-stream-receives"
GROUP = "sdk-integration"
SERVICES = ["kinesis", "stepfunctions"]

_CAUGHT_NAME = "Kinesis.ResourceNotFoundException"
# An express state machine stays DELETING for a minute or more before it stops describing.
_MACHINE_GONE_WAIT_S = 420


def _undo(fn, *gone_codes: str):
    """Cleanup callable for ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """The (code, message) a refused call carries; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _workflow() -> str:
    """PutRecord from execution input; the not-found error name gets a catcher of its own."""
    return json.dumps({
        "StartAt": "Put",
        "States": {
            "Put": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:kinesis:putRecord",
                "Parameters": {
                    "StreamName.$": "$.stream",
                    "PartitionKey.$": "$.key",
                    "Data.$": "$.data",
                },
                "ResultSelector": {"seq.$": "$.SequenceNumber", "shard.$": "$.ShardId"},
                "ResultPath": "$.put",
                "Catch": [
                    {"ErrorEquals": [_CAUGHT_NAME], "ResultPath": "$.err", "Next": "NoStream"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.err", "Next": "Elsewhere"},
                ],
                "Next": "Written",
            },
            "Written": {"Type": "Pass", "Result": "written", "ResultPath": "$.path", "End": True},
            "NoStream": {"Type": "Pass", "Result": "no-stream", "ResultPath": "$.path", "End": True},
            "Elsewhere": {"Type": "Pass", "Result": "elsewhere", "ResultPath": "$.path", "End": True},
        },
    })


def _make_stream(kin, name: str, ctx) -> None:
    kin.create_stream(StreamName=name, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: _drop_stream(kin, name), "ResourceNotFoundException"))
    kin.get_waiter("stream_exists").wait(StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_stream(kin, name: str) -> None:
    kin.delete_stream(StreamName=name, EnforceConsumerDeletion=True)


def _drop_machine(sfn, arn: str) -> None:
    """Delete the workflow and read it until gone, so its role is removed only afterwards."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _MACHINE_GONE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine still describes {_MACHINE_GONE_WAIT_S} s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _run(sfn, machine: str, payload: dict) -> dict:
    for attempt in range(8):
        out = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(payload))
        assert out["status"] == "SUCCEEDED", (
            f"every path ends in a Pass state, yet the execution ended {out['status']!r}: "
            f"{out.get('error')!r} {out.get('cause')!r}")
        result = json.loads(out["output"])
        # States.TaskFailed here means the role could not be assumed yet: IAM is still propagating.
        if result.get("err", {}).get("Error") != "States.TaskFailed" or attempt == 7:
            return result
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _record_at(kin, stream: str, shard: str, seq: str) -> dict:
    it = None
    for attempt in range(8):  # a just-created stream's shard may not be addressable at once
        try:
            it = kin.get_shard_iterator(StreamName=stream, ShardId=shard,
                                        ShardIteratorType="AT_SEQUENCE_NUMBER",
                                        StartingSequenceNumber=seq)["ShardIterator"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    for _ in range(15):  # GetRecords may answer empty before it reaches the record
        page = kin.get_records(ShardIterator=it, Limit=1)
        if page["Records"]:
            return page["Records"][0]
        it = page["NextShardIterator"]
        time.sleep(1)
    raise AssertionError(f"no record readable at sequence number {seq!r} of shard {shard!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A workflow's Kinesis PutRecord task on a stream that does not exist fails as
    Kinesis.ResourceNotFoundException for its catcher, while the same task on a live stream writes a
    record a shard reader sees, and the same input succeeds once that stream is created.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    kin = ctx.client("kinesis")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-kput-")
    live = f"{base}-live"
    later = f"{base}-later"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="put-own-streams", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord",
            "Resource": f"arn:aws:kinesis:{ctx.region}:{ctx.account}:stream/{base}-*"}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=base, PolicyName="put-own-streams"),
                         "NoSuchEntity"))

    _make_stream(kin, live, ctx)

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=base, definition=_workflow(), roleArn=role, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # a new role becomes assumable with no signal to poll
    ctx.on_cleanup(_undo(lambda m=machine: _drop_machine(sfn, m), "StateMachineDoesNotExist"))

    # Positive control: the live stream receives the record once the role's grant is in effect.
    sent = {"stream": live, "key": "order-17", "data": "first payload for the live stream"}
    good: dict = {}
    for attempt in range(8):
        good = _run(sfn, machine, sent)
        if good["path"] == "written":
            break
        time.sleep(min(2 ** attempt, 10))  # the inline grant propagates with no signal to poll
    assert good["path"] == "written", f"the live stream took path {good['path']!r}: {good.get('err')!r}"
    rec = _record_at(kin, live, good["put"]["shard"], good["put"]["seq"])
    assert rec["Data"] == sent["data"].encode(), (
        f"the shard holds {rec['Data']!r} for the task's record, expected {sent['data']!r} as bytes")
    assert rec["PartitionKey"] == sent["key"], f"the record's partition key is {rec['PartitionKey']!r}"

    code, text = _refused(lambda: kin.describe_stream_summary(StreamName=later))
    assert code == "ResourceNotFoundException", f"describing the never-created stream gave {code!r}"
    assert text.startswith(f"Stream {later} under account ") and text.endswith(" not found."), (
        f"describing the stream that was never created answered {text!r}")

    missed = _run(sfn, machine, {"stream": later, "key": "order-18", "data": "second payload"})
    assert missed["path"] == "no-stream", (
        f"the missing stream took path {missed['path']!r} with {missed.get('err')!r}")
    assert missed["err"]["Error"] == _CAUGHT_NAME, f"the caught error is {missed['err']['Error']!r}"
    lead = missed["err"]["Cause"].split(" (Service:")[0]
    assert lead.startswith(f"Stream {later} under account ") and lead.endswith(" not found."), (
        f"the caught cause starts {lead!r}")
    assert "put" not in missed, f"the refused task still produced a result: {missed['put']!r}"
    after = _refused(lambda: kin.describe_stream_summary(StreamName=later))
    assert after[0] == "ResourceNotFoundException", (
        f"the refused PutRecord left a stream behind: describing it answered {after!r}")

    _make_stream(kin, later, ctx)
    healed: dict = {}
    for attempt in range(6):
        healed = _run(sfn, machine, {"stream": later, "key": "order-18", "data": "second payload"})
        if healed["path"] == "written":
            break
        time.sleep(min(2 ** attempt, 10))  # a just-created stream may answer not-found briefly
    assert healed["path"] == "written", (
        f"once the stream exists the same input took path {healed['path']!r}: {healed.get('err')!r}")
    rec2 = _record_at(kin, later, healed["put"]["shard"], healed["put"]["seq"])
    assert rec2["Data"] == b"second payload", f"the created stream holds {rec2['Data']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
