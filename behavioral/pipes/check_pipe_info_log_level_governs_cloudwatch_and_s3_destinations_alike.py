"""pipe-info-log-level-governs-cloudwatch-and-s3-destinations-alike."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pipe-info-log-level-governs-cloudwatch-and-s3-destinations-alike"
GROUP = "logging"
SERVICES = ["pipes"]

_PIPE_WAIT_S = 420.0
_LOG_WAIT_S = 900.0
# Steps the guide lists for INFO and above, and steps it lists for TRACE only.
_INFO_STEPS = {"EXECUTION_STARTED", "EXECUTION_SUCCEEDED", "TARGET_STAGE_ENTERED",
               "TARGET_STAGE_SUCCEEDED"}
_TRACE_ONLY_STEPS = {"TARGET_INVOCATION_STARTED", "TARGET_INVOCATION_SUCCEEDED",
                     "TARGET_TRANSFORMATION_STARTED", "TARGET_TRANSFORMATION_SUCCEEDED"}
# The TRACE-only steps every delivered record passes through when the pipe has no transformation.
_TRACE_INVOCATION_STEPS = {"TARGET_INVOCATION_STARTED", "TARGET_INVOCATION_SUCCEEDED"}
# The LogLevel values a written record can carry (every documented level but OFF).
_RECORD_LEVELS = {"ERROR", "INFO", "TRACE"}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_running(ctx, pipes, name: str) -> dict:
    deadline = time.monotonic() + min(_PIPE_WAIT_S, max((ctx.time_left() or 900.0) - 90, 30))
    pause = 2.0
    while True:
        desc = pipes.describe_pipe(Name=name)
        state = desc["CurrentState"]
        if state == "RUNNING":
            return desc
        assert not state.endswith("FAILED"), (
            f"pipe reached {state!r} instead of RUNNING: {desc.get('StateReason')!r}"
        )
        assert time.monotonic() < deadline, f"pipe still {state!r}, never reached RUNNING"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_pipe(pipes, name: str) -> None:
    """Delete the pipe and wait until DescribePipe no longer finds it."""
    deadline = time.monotonic() + 240
    pause = 2.0
    for attempt in range(6):
        try:
            pipes.delete_pipe(Name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            # A pipe still creating or updating refuses DeletePipe until it settles.
            if code != "ConflictException" or attempt == 5:
                raise
            time.sleep(5 * (attempt + 1))
    while True:
        try:
            pipes.describe_pipe(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipe {name!r} still present 240s after DeletePipe")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object, then the bucket; a late log object is removed on the next round."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _reap_log_group(logs, name: str) -> None:
    """Delete the log group until three reads in a row find it absent."""
    deadline = time.monotonic() + 120
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for 120s")
            time.sleep(2)


def _queue(ctx, sqs, prefix: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _parse_lines(raw: bytes) -> list[dict]:
    """Log records from one S3 object: JSON per line, gzip-compressed or plain."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    text = raw.decode("utf-8").strip()
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _s3_records(s3, bucket: str, prefix: str) -> list[dict]:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            out.extend(_parse_lines(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()))
    return out


def _cw_records(logs, group: str) -> list[dict]:
    out = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        out.extend(json.loads(e["message"]) for e in page["events"])
    return out


def _steps_of(records: list[dict], execution_id: str) -> set[str]:
    return {r["messageType"].upper() if "_" in r["messageType"] else _snake(r["messageType"])
            for r in records if r.get("executionId") == execution_id}


def _snake(camel: str) -> str:
    """ExecutionSucceeded -> EXECUTION_SUCCEEDED, so both spellings compare equal."""
    out = []
    for i, ch in enumerate(camel):
        if ch.isupper() and i:
            out.append("_")
        out.append(ch.upper())
    return "".join(out)


def _await_steps(ctx, read, want: set[str], what: str, execution_id: str | None = None):
    """Poll ``read`` until one execution (``execution_id`` when given) has logged every step
    in ``want``; returns (records, that execution id)."""
    deadline = time.monotonic() + min(_LOG_WAIT_S, max((ctx.time_left() or 900.0) - 150, 60))
    pause = 2.0
    while True:
        records = read()
        ids = [execution_id] if execution_id else sorted(
            {r["executionId"] for r in records if "executionId" in r})
        for eid in ids:
            if want <= _steps_of(records, eid):
                return records, eid
        assert time.monotonic() < deadline, (
            f"the {what} destination never held {sorted(want)!r} for one execution; "
            f"records {records!r}"
        )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _make_pipe(ctx, pipes, role_arn: str, src_arn: str, dst_arn: str, log_config: dict) -> str:
    name = ctx.unique_name("sim2real-pipelog-")
    for attempt in range(8):  # IAM propagation of the new role
        try:
            pipes.create_pipe(
                Name=name, RoleArn=role_arn, Source=src_arn, Target=dst_arn,
                SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
                LogConfiguration=log_config, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    ctx.on_cleanup(lambda: _delete_pipe(pipes, name))
    return name


def _await_delivery(sqs, url: str, marker: str) -> None:
    deadline = time.monotonic() + 180
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        if any(marker in m["Body"] for m in got.get("Messages", [])):
            return
        assert time.monotonic() < deadline, f"the record {marker!r} never reached the target"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pipe's LogConfiguration.Level applies to every destination: the same record yields the
    INFO execution steps, and no TRACE-only step, in both CloudWatch Logs and S3 at INFO, and
    adds the target invocation steps in both at TRACE.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes-logs.html
    """
    pipes = ctx.client("pipes")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-pipelog-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "delivery.logs.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
            {"Effect": "Allow", "Principal": {"Service": "delivery.logs.amazonaws.com"},
             "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }))

    # One wiring per level: its own source, target, log group and S3 prefix.
    wiring = {}
    for level in ("INFO", "TRACE"):
        src_url, src_arn = _queue(ctx, sqs, f"sim2real-pipelog-{level.lower()}-src-")
        dst_url, dst_arn = _queue(ctx, sqs, f"sim2real-pipelog-{level.lower()}-dst-")
        group = "/aws/vendedlogs/pipes/" + ctx.unique_name(f"sim2real-pipelog-{level.lower()}-")
        ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        wiring[level] = {
            "src_url": src_url, "src_arn": src_arn, "dst_url": dst_url, "dst_arn": dst_arn,
            "group": group, "group_arn": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
            "prefix": f"pipe-logs-{level.lower()}",
        }

    role = ctx.unique_name("sim2real-pipelog-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="pipe", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
             "Resource": [w["src_arn"] for w in wiring.values()]},
            {"Effect": "Allow", "Action": "sqs:SendMessage",
             "Resource": [w["dst_arn"] for w in wiring.values()]},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [a for w in wiring.values()
                          for a in (w["group_arn"], w["group_arn"] + ":*")]},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="pipe"),
                             "NoSuchEntity"))

    for level, w in wiring.items():
        w["name"] = _make_pipe(ctx, pipes, role_arn, w["src_arn"], w["dst_arn"], {
            "Level": level,
            "CloudwatchLogsLogDestination": {"LogGroupArn": w["group_arn"]},
            "S3LogDestination": {"BucketName": bucket, "BucketOwner": ctx.account,
                                 "OutputFormat": "json", "Prefix": w["prefix"]},
        })
    for level, w in wiring.items():
        stored = _wait_running(ctx, pipes, w["name"])["LogConfiguration"]
        assert stored.get("Level") == level and stored.get("S3LogDestination", {}).get(
            "BucketName") == bucket, f"DescribePipe should echo both destinations at {level}: {stored!r}"

    marker = ctx.unique_name("logged-")
    for w in wiring.values():
        sqs.send_message(QueueUrl=w["src_url"], MessageBody=json.dumps({"marker": marker}))
    for w in wiring.values():
        _await_delivery(sqs, w["dst_url"], marker)

    def readers(w):
        return (lambda: _cw_records(logs, w["group"]),
                lambda: _s3_records(s3, bucket, w["prefix"]))

    want = {"INFO": _INFO_STEPS, "TRACE": _INFO_STEPS | _TRACE_INVOCATION_STEPS}
    for level, w in wiring.items():
        read_cw, read_s3 = readers(w)
        _, w["execution_id"] = _await_steps(ctx, read_cw, want[level], f"{level} CloudWatch Logs")
        _await_steps(ctx, read_s3, want[level], f"{level} S3", w["execution_id"])

    # Both levels' records have landed, so the reads below see each execution complete.
    steps = {}
    for level, w in wiring.items():
        read_cw, read_s3 = readers(w)
        cw, s3_recs = read_cw(), read_s3()
        eid = w["execution_id"]
        steps[level] = (_steps_of(cw, eid), _steps_of(s3_recs, eid))
        w["levels"] = {r.get("logLevel") for r in cw + s3_recs if r.get("executionId") == eid}

    info_cw, info_s3 = steps["INFO"]
    trace_cw, trace_s3 = steps["TRACE"]
    assert not (info_cw | info_s3) & _TRACE_ONLY_STEPS, (
        f"INFO must log no TRACE-only step to either destination: CloudWatch Logs "
        f"{sorted(info_cw)!r}, S3 {sorted(info_s3)!r}"
    )
    assert info_s3 == info_cw, (
        f"at INFO S3 should hold the same steps as CloudWatch Logs: S3 {sorted(info_s3)!r} vs "
        f"CloudWatch Logs {sorted(info_cw)!r}"
    )
    assert trace_s3 == trace_cw, (
        f"at TRACE S3 should hold the same steps as CloudWatch Logs: S3 {sorted(trace_s3)!r} vs "
        f"CloudWatch Logs {sorted(trace_cw)!r}"
    )
    assert trace_cw - info_cw >= _TRACE_INVOCATION_STEPS, (
        f"TRACE should add {sorted(_TRACE_INVOCATION_STEPS)!r} over INFO for the same record: "
        f"TRACE {sorted(trace_cw)!r}, INFO {sorted(info_cw)!r}"
    )
    for level, w in wiring.items():
        assert w["levels"] and w["levels"] <= _RECORD_LEVELS, (
            f"every {level} record should carry a logLevel from {sorted(_RECORD_LEVELS)!r}: "
            f"{w['levels']!r}"
        )
    assert "TRACE" not in wiring["INFO"]["levels"], (
        f"no record of the INFO pipe should be labelled TRACE: {wiring['INFO']['levels']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
