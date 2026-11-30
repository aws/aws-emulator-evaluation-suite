"""kinesis-esm-tumbling-window-past-900-seconds-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kinesis-esm-tumbling-window-past-900-seconds-rejected"
GROUP = "event-source-mapping-limits"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'state': event.get('state', {})}\n"


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: the check's remaining budget less a teardown reserve, floored."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(15.0, min(cap, left - 90.0))


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _until(ctx, read, done, what: str, cap: float = 180.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + _wait_budget(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


def _retry_propagation(ctx, call, marker: str):
    """Run ``call`` again while a fresh role's grant is still reaching Lambda (bounded)."""
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or marker not in err.get("Message", ""):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _gone_mapping(lam, uuid: str) -> None:
    lam.delete_event_source_mapping(UUID=uuid)
    for _ in range(60):
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"event source mapping {uuid} was still present after its delete")


def _gone_stream(kinesis, name: str) -> None:
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    for _ in range(60):
        try:
            kinesis.describe_stream_summary(StreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stream {name} was still present after its delete")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Kinesis event source mapping takes a 900-second tumbling window and refuses 901,
    keeping the window it already had.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-kinesis-windows.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateEventSourceMapping.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    logs = ctx.client("logs")

    stream = ctx.unique_name("sim2real-behav-tw-")
    kinesis.create_stream(
        StreamName=stream, ShardCount=1, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda s=stream: _gone_stream(kinesis, s), "ResourceNotFoundException"))
    summary = _until(
        ctx, lambda: kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", f"stream {stream}",
    )
    stream_arn = summary["StreamARN"]

    role = ctx.unique_name("sim2real-behav-tw-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    reader = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:DescribeStream", "kinesis:DescribeStreamSummary", "kinesis:GetRecords",
                   "kinesis:GetShardIterator", "kinesis:ListShards", "kinesis:ListStreams",
                   "kinesis:SubscribeToShard"],
        "Resource": stream_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="stream-reader", PolicyDocument=json.dumps(reader))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="stream-reader"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-tw-fn-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    _retry_propagation(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _zip_source()}, Tags={"sim2real": CHECK},
    ), "cannot be assumed")
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s in ("Active", "Failed"), f"function {fn}")

    mapping = _retry_propagation(ctx, lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=stream_arn, StartingPosition="LATEST", Enabled=False,
        TumblingWindowInSeconds=60,
    ), "permission")
    uuid = mapping["UUID"]
    ctx.on_cleanup(_teardown(lambda u=uuid: _gone_mapping(lam, u), "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid)["State"],
           lambda s: s == "Disabled", f"mapping {uuid}")

    lam.update_event_source_mapping(UUID=uuid, TumblingWindowInSeconds=900)
    at_limit = _until(ctx, lambda: lam.get_event_source_mapping(UUID=uuid),
                      lambda m: m["State"] == "Disabled", f"mapping {uuid} after the update")
    assert at_limit["TumblingWindowInSeconds"] == 900, (
        f"the mapping reads a window of {at_limit.get('TumblingWindowInSeconds')!r} after it was "
        f"set to 900, expected 900")

    got = _refusal(lambda: lam.update_event_source_mapping(UUID=uuid, TumblingWindowInSeconds=901))
    want = ("ValidationException",
            "1 validation error detected: Value '901' at 'tumblingWindowInSeconds' failed to "
            "satisfy constraint: Member must have value less than or equal to 900")
    assert got == want, f"a 901-second window was answered {got!r}, expected {want!r}"

    after = lam.get_event_source_mapping(UUID=uuid)
    assert after["TumblingWindowInSeconds"] == 900, (
        f"after the refused update the mapping reads a window of "
        f"{after.get('TumblingWindowInSeconds')!r}, expected it to keep 900")
    assert after["State"] == "Disabled", f"the refused update left the mapping {after['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
