"""dynamodb-stream-automatic-bisect-retries-only-the-failing-half."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dynamodb-stream-automatic-bisect-retries-only-the-failing-half"
GROUP = "error-propagation"
SERVICES = ["dynamodb", "lambda", "pipes", "sqs"]

_ITEMS = ["item-0", "item-1", "item-2", "item-3", "item-4", "item-5"]
_POISON = "item-4"

# The target: posts one note per invocation naming the items' sort keys and stream sequence
# numbers it was handed, then fails the whole invocation when the poisoned key is among them.
_FUNCTION = """
import json
import os

import boto3

notes = boto3.client("sqs")


def handler(event, context):
    sks = [rec["dynamodb"]["Keys"]["sk"]["S"] for rec in event]
    seqs = [rec["dynamodb"]["SequenceNumber"] for rec in event]
    poisoned = os.environ["POISON"] in sks
    notes.send_message(
        QueueUrl=os.environ["NOTES_URL"],
        MessageBody=json.dumps({"sks": sks, "seqs": seqs, "poisoned": poisoned}),
    )
    if poisoned:
        raise ValueError("this invocation was handed a poisoned item")
    return {"batchItemFailures": []}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out.
    """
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


def _time_box(ctx, want_s: float) -> float:
    """``want_s`` seconds, trimmed so the runner's remaining time still covers cleanup."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(5.0, min(want_s, left - 30.0))


def _service_role(iam, ctx, stem: str, service: str, allow: list) -> str:
    """ARN of a new role ``service`` assumes, holding only the ``allow`` statements inline."""
    role_name = ctx.unique_name(stem)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="grants",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": allow}),
    )
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="grants"),
        "NoSuchEntity"))
    return arn


def _new_queue(sqs, ctx, stem: str) -> tuple[str, str]:
    """(url, arn) of a new standard queue whose delete is registered."""
    url = sqs.create_queue(QueueName=ctx.unique_name(stem)[:80],
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda q=url: sqs.delete_queue(QueueUrl=q),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]
    return url, attrs["QueueArn"]


def _collect(sqs, url: str, into: dict) -> None:
    """Receive and delete everything currently on ``url``, keeping each body by MessageId."""
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=1).get("Messages", [])
        if not got:
            return
        for msg in got:
            into[msg["MessageId"]] = json.loads(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _remove_pipe(ctx, pipes, name: str) -> None:
    """Delete the pipe, then read until it is gone, so nothing it uses is removed under it."""
    pipes.delete_pipe(Name=name)
    deadline = time.monotonic() + _time_box(ctx, 150)
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still described after its delete")
        time.sleep(2)


def _is_half(part: list, whole: list) -> bool:
    """Whether ``part`` is the leading or trailing half of ``whole``, both in stream order."""
    n = len(whole)
    if n < 2 or len(part) not in (n // 2, n - n // 2):
        return False
    return part == whole[:len(part)] or part == whole[n - len(part):]


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A DynamoDB-stream pipe set to AUTOMATIC_BISECT splits a batch its function fails into halves,
    re-sends only halves that failed, delivers every healthy item after it is apart from the poisoned
    one, and dead-letters only the poisoned item's record with its DynamoDB stream batch info.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeSourceDynamoDBStreamParameters.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-dynamodb.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-error-troubleshooting.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-batching-concurrency.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    pipes = ctx.client("pipes")
    sqs = ctx.client("sqs")

    notes_url, notes_arn = _new_queue(sqs, ctx, "sim2real-xsvc-notes-")
    dlq_url, dlq_arn = _new_queue(sqs, ctx, "sim2real-xsvc-ddbdlq-")
    partition = notes_arn.split(":")[1]

    table = ctx.unique_name("sim2real-xsvc-halves-")[:255]
    fn = ctx.unique_name("sim2real-xsvc-halves-fn-")[:64]
    table_arn = f"arn:{partition}:dynamodb:{ctx.region}:{ctx.account}:table/{table}"
    fn_arn_expected = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    # Both roles are made first so their grants have the table and function setup to propagate.
    pipe_role = _service_role(iam, ctx, "sim2real-xsvc-halves-pipe-", "pipes.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                    "dynamodb:GetShardIterator"],
         "Resource": f"{table_arn}/stream/*"},
        {"Effect": "Allow", "Action": "dynamodb:ListStreams", "Resource": "*"},
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn_expected},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq_arn},
    ])
    fn_role = _service_role(iam, ctx, "sim2real-xsvc-halves-fn-", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": notes_arn},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
    ])

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "sk", "KeyType": "RANGE"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "KEYS_ONLY"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    described = ddb.describe_table(TableName=table)["Table"]
    stream_arn = described.get("LatestStreamArn")
    assert described["TableArn"] == table_arn, (
        f"table ARN {described['TableArn']!r} is not the documented form {table_arn!r}")
    assert stream_arn and stream_arn.startswith(f"{table_arn}/stream/"), (
        f"stream-enabled table reports LatestStreamArn {stream_arn!r}")

    # Every item shares one partition key, so its changes sit on one stream shard in write order,
    # and all are written before the pipe exists, so its TRIM_HORIZON read finds all six.
    for sk in _ITEMS:
        ddb.put_item(TableName=table, Item={"pk": {"S": "one-partition"}, "sk": {"S": sk}})

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _FUNCTION)
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=fn_role, Handler="main.handler",
                Code={"ZipFile": blob.getvalue()}, Timeout=30,
                Environment={"Variables": {"NOTES_URL": notes_url, "POISON": _POISON}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-made execution role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert fn_arn == fn_arn_expected, (
        f"function ARN {fn_arn!r} is not the documented form {fn_arn_expected!r}")

    pipe = ctx.unique_name("sim2real-xsvc-halves-")[:64]
    for attempt in range(8):
        try:
            pipes.create_pipe(
                Name=pipe, RoleArn=pipe_role, Source=stream_arn, Target=fn_arn,
                DesiredState="RUNNING",
                SourceParameters={"DynamoDBStreamParameters": {
                    "StartingPosition": "TRIM_HORIZON",
                    "BatchSize": len(_ITEMS),
                    "MaximumBatchingWindowInSeconds": 2,
                    "MaximumRetryAttempts": 0,
                    "OnPartialBatchItemFailure": "AUTOMATIC_BISECT",
                    "DeadLetterConfig": {"Arn": dlq_arn},
                }},
                TargetParameters={"LambdaFunctionParameters": {
                    "InvocationType": "REQUEST_RESPONSE"}},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # The pipe role is refused until its grants have propagated.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: _remove_pipe(ctx, pipes, pipe), "NotFoundException"))

    deadline = time.monotonic() + _time_box(ctx, 300)
    while True:
        desc = pipes.describe_pipe(Name=pipe)
        if desc["CurrentState"] == "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"pipe still {desc['CurrentState']!r} at its deadline, expected RUNNING; "
                f"StateReason {desc.get('StateReason')!r}")
        time.sleep(2)

    notes: dict = {}
    letters: dict = {}
    healthy = set(_ITEMS) - {_POISON}
    wait_s = _time_box(ctx, 360)
    deadline = time.monotonic() + wait_s
    while True:
        _collect(sqs, notes_url, notes)
        _collect(sqs, dlq_url, letters)
        delivered = {sk for n in notes.values() if not n["poisoned"] for sk in n["sks"]}
        if letters and healthy <= delivered:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"within {wait_s:.0f}s the function was handed {list(notes.values())!r} and the "
                f"dead-letter queue held {list(letters.values())!r}; expected every healthy item "
                f"delivered and one dead letter")
        time.sleep(2)

    seq_of = {}
    for note in notes.values():
        assert len(note["sks"]) == len(note["seqs"]), f"malformed invocation note {note!r}"
        seq_of.update(zip(note["sks"], note["seqs"]))
    assert set(seq_of) == set(_ITEMS), (
        f"the function was handed items {sorted(seq_of)!r}, expected exactly {_ITEMS!r}")

    # Each note lists its records in the order the pipe handed them over, which is stream order.
    batches = [(n["sks"], n["poisoned"]) for n in notes.values()]
    failed = [sks for sks, poisoned in batches if poisoned]
    passed = [sks for sks, poisoned in batches if not poisoned]
    full = [sks for sks in failed if sorted(sks) == _ITEMS]
    assert full, f"the six items were never handed over as one batch; batches {batches!r}"
    for sks in full:
        assert [int(seq_of[sk]) for sk in sks] == sorted(int(seq_of[sk]) for sk in sks), (
            f"the full batch {sks!r} is not in sequence-number order")
    assert [_POISON] in failed, (
        f"the poisoned item was never isolated in a batch of its own; failed batches {failed!r}")
    for sks, _poisoned in batches:
        if sorted(sks) == _ITEMS:
            continue
        assert any(_is_half(sks, whole) for whole in failed), (
            f"batch {sks!r} is not a half of any failed batch {failed!r}: bisecting re-sends only "
            f"halves of a batch that failed")
    assert {sk for sks in passed for sk in sks} == healthy, (
        f"every healthy item, and only those, must succeed after the split; succeeding batches "
        f"{passed!r}")

    _collect(sqs, dlq_url, letters)
    assert len(letters) == 1, f"expected one dead letter, got {list(letters.values())!r}"
    info = next(iter(letters.values())).get("DDBStreamBatchInfo")
    assert isinstance(info, dict), f"dead letter carries no DDBStreamBatchInfo: {letters!r}"
    assert info.get("batchSize") == 1, (
        f"dead letter batchSize {info.get('batchSize')!r}, expected 1: only the poisoned record")
    assert info.get("startSequenceNumber") == seq_of[_POISON] == info.get("endSequenceNumber"), (
        f"dead letter spans {info.get('startSequenceNumber')!r}..{info.get('endSequenceNumber')!r}"
        f", expected only the poisoned record's sequence number {seq_of[_POISON]!r}")
    assert info.get("streamArn") == stream_arn, (
        f"dead letter names stream {info.get('streamArn')!r}, expected the pipe's source stream")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
