"""skipped-records-metric-is-not-published-when-the-role-lacks-put-metric-data."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "skipped-records-metric-is-not-published-when-the-role-lacks-put-metric-data"
GROUP = "environment-fidelity"
SERVICES = ["cloudwatch", "dynamodb", "lambda"]


# timing:real-time — metric: 165 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/AlarmThatSendsEmail.html
@tags("axis:negative-delivery", "concern:metrics", "concern:negative-classes", "plane:data",
      "dp:api", "timing:real-time")
def run(ctx) -> None:
    """Without cloudwatch:PutMetricData the handler logs the refusal and no datapoint lands; with it, one.

    The earlier swallowed publish never replays: granting the permission and forcing a second
    skipped INSERT brings the Sum to exactly 1, not 2.
    """
    est = _onyx(ctx, grants=("StreamRead",))
    t0 = time.time()
    since = _since_ms()
    _bulk(ctx, est["regression"]["name"], "reg-req-denied-001")
    inv = _await_invocation(ctx, est, "reg-req-denied-001", "INSERT", since)
    warn = [line for line in inv["lines"] if line.startswith("Failed to publish skipped records")]
    assert len(warn) == 1, f"the denied publish was not reported: {inv['lines']!r}"
    assert "AccessDenied" in warn[0] and "cloudwatch:PutMetricData" in warn[0], warn[0]

    _grant(ctx, est["role"], "PutMetric")
    # IAM propagation exposes no condition; the bounded retry is a fresh skipped INSERT per round
    # until one of them publishes.
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    n = 0
    while True:
        n += 1
        rid = f"reg-req-granted-{n:03d}"
        _bulk(ctx, est["regression"]["name"], rid)
        inv = _await_invocation(ctx, est, rid, "INSERT", since)
        if not any(line.startswith("Failed to publish") for line in inv["lines"]):
            break
        assert time.monotonic() < deadline, "the PutMetricData grant never took effect"
    total, samples = _await_sum(ctx, est["namespace"], t0, 1)
    assert (total, samples) == (1.0, 1.0), (
        f"SkippedRecords sums to {total} over {samples} samples; only the publish after the grant "
        f"may have landed")


#: Every stack-pinned physical name (BasaltRegressionRequests-alpha, BasaltRequests-alpha,
#: Basalt-OnyxHandler-alpha, OnyxRetryQueue-alpha, OnyxDLQ-alpha, Basalt-OnyxSkippedRecords-alpha)
#: is minted from ctx.unique_name instead.
_PREFIX = "sim2real-onyx-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-onyx"}
#: The stack pins python3.10, which Lambda no longer accepts on CreateFunction; the handler uses
#: nothing 3.12 changed.
_RUNTIME = "python3.12"
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
#: A fresh role, function and mapping converge within a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 150
#: Stream -> mapping -> invocation -> CloudWatch Logs, polled to the condition.
_DELIVERY_DEADLINE_S = 240
#: A late log flush can recreate a deleted group; it must stay gone this long.
_LOG_QUIET_S = 20
_LOG_REAP_DEADLINE_S = 240
#: The handler's own log phrases, and the only lines a poll needs (LOGLEVEL=10 also emits botocore's
#: DEBUG chatter for the PutMetricData call, which no assertion reads).
_LOG_PATTERN = ('?"Received event" ?"Skipping record" ?"Processing request" ?"Processed " '
                '?"Triggering Quartz" ?"Failed to publish" ?"retry message"')


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _table(ctx, kind: str, view: str | None = "NEW_AND_OLD_IMAGES") -> dict:
    """One of the stack's PAY_PER_REQUEST tables keyed by `id`, with its stream (view None: none)."""
    ddb = ctx.client("dynamodb")
    name = _name(ctx, kind)
    kw = {}
    if view:
        kw["StreamSpecification"] = {"StreamEnabled": True, "StreamViewType": view}
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()], **kw,
    )
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("dynamodb").delete_table(TableName=name),
                                  f"dynamodb table {name}"))
    desc = _wait_table(ctx, name)
    return {"name": name, "arn": desc["TableArn"], "stream": desc.get("LatestStreamArn", ""),
            "view": view}


def _wait_table(ctx, name: str) -> dict:
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        desc = ddb.describe_table(TableName=name)["Table"]
        if desc["TableStatus"] == "ACTIVE":
            return desc
        assert time.monotonic() < deadline, f"table {name} stuck in {desc['TableStatus']!r}"
        time.sleep(2)


def _policy(ctx, which: str) -> dict:
    """The stack's grants, one inline policy each: grantStreamRead, PutMetricData, the retry queue."""
    stmts = {
        "StreamRead": [
            {"Effect": "Allow", "Action": "dynamodb:ListStreams", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                        "dynamodb:GetShardIterator"],
             "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{_PREFIX}*/stream/*"},
        ],
        "PutMetric": [{"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}],
        "Queues": [{
            "Effect": "Allow",
            "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
                       "sqs:ChangeMessageVisibility", "sqs:GetQueueUrl", "sqs:SendMessage"],
            "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{_PREFIX}*"}],
    }[which]
    return {"Version": "2012-10-17", "Statement": stmts}


def _role(ctx, grants=("StreamRead", "PutMetric")) -> tuple[str, str]:
    """The stack's OnyxRole: basic execution plus the named grants."""
    iam = ctx.client("iam")
    name = _name(ctx, "role")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    for which in grants:
        _grant(ctx, name, which)
    return name, arn


def _grant(ctx, role: str, which: str) -> None:
    ctx.client("iam").put_role_policy(RoleName=role, PolicyName=which,
                                      PolicyDocument=json.dumps(_policy(ctx, which)))


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _function(ctx, role_arn: str, env: dict, *, source: str | None = None, timeout: int = 300,
              memory: int = 512, dlq_arn: str | None = None) -> dict:
    """The Onyx function: index.handler, 300 s, 512 MB, the Onyx handler below by default.

    A role minted seconds ago is not yet assumable by Lambda; that one refusal is retried, bounded.
    The log-group reap is registered BEFORE the create, so LIFO runs it after the delete.
    """
    lam = ctx.client("lambda")
    fn = _name(ctx, "handler")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(ctx, group))
    kw = {"DeadLetterConfig": {"TargetArn": dlq_arn}} if dlq_arn else {}
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(source if source is not None else _ONYX_SRC)},
                Timeout=timeout, MemorySize=memory, Environment={"Variables": env},
                Tags=_TAGS, **kw,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "assumed" not in str(exc) or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=fn),
                                  f"lambda function {fn}"))
    _wait_function(ctx, fn)
    return {"fn": fn, "arn": arn, "group": group}


def _wait_function(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return cfg
        assert time.monotonic() < deadline, (
            f"function {fn} did not settle: State={cfg.get('State')!r} "
            f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _esm(ctx, fn: str, source_arn: str, *, start: str | None = "TRIM_HORIZON", **kw) -> str:
    """One event source mapping, created with a bounded retry on the fresh role's IAM propagation.

    The stack's DynamoEventSource is LATEST, batch 1, 3 retries. A suite check maps from TRIM_HORIZON
    instead, so a record written before the mapping starts polling is still delivered: the claim
    under test is the handler's filter, not the arming race of LATEST.
    """
    lam = ctx.client("lambda")
    args = {"FunctionName": fn, "EventSourceArn": source_arn, "BatchSize": 1, **kw}
    if start is not None:
        args["StartingPosition"] = start
        args.setdefault("MaximumRetryAttempts", 3)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            uuid = lam.create_event_source_mapping(**args)["UUID"]
            break
        except ClientError as exc:
            msg = str(exc)
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    not ("Cannot access stream" in msg or "does not have permissions" in msg) or \
                    time.monotonic() > deadline:
                raise
            time.sleep(4)
    ctx.on_cleanup(lambda: _quiet(
        lambda: ctx.client("lambda").delete_event_source_mapping(UUID=uuid), f"mapping {uuid}"))
    _wait_esm(ctx, uuid, "Enabled")
    return uuid


def _wait_esm(ctx, uuid: str, state: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        m = lam.get_event_source_mapping(UUID=uuid)
        if m["State"] == state:
            return m
        assert time.monotonic() < deadline, f"mapping {uuid} stuck in {m['State']!r}, want {state!r}"
        time.sleep(3)


def _onyx(ctx, *, view="NEW_AND_OLD_IMAGES", basalt_view=None, source=None,
          grants=("StreamRead", "PutMetric")) -> dict:
    """The estate in boto3: the regression and BAT tables, the Onyx role, the Onyx function (the
    handler below, fault intact) and one stream mapping per table."""
    reg = _table(ctx, "regression", view)
    bas = _table(ctx, "basalt", basalt_view or view)
    role, role_arn = _role(ctx, grants)
    ns = f"Sim2Real/Onyx/{reg['name']}"
    env = {"LOGLEVEL": "10", "STAGE": "alpha", "BASALT_REQUESTS_TABLE": bas["name"],
           "ONYX_METRIC_NAMESPACE": ns}
    fn = _function(ctx, role_arn, env, source=source)
    esms = {"regression": _esm(ctx, fn["fn"], reg["stream"]),
            "basalt": _esm(ctx, fn["fn"], bas["stream"])}
    return {"regression": reg, "basalt": bas, "role": role, "role_arn": role_arn,
            "namespace": ns, "env": env, "esms": esms, **fn}


def _item(rid: str, state: str, ts: str, **extra) -> dict:
    """A Basalt request item, as `_bulk` and `_bat_buffer` write it."""
    item = {
        "id": {"S": rid}, "team_id": {"S": "team-analytics-001"}, "device_type": {"S": "Draco"},
        "build_type": {"S": "Corvus"}, "build_number": {"S": f"P0-Corvus-{rid}"},
        "priority": {"S": "P0"}, "devices": {"L": [{"S": "Orion"}]},
        "alexa_version": {"S": "Vela"}, "release_branch": {"S": "B41"},
        "state": {"S": state}, "created_by": {"S": "Flint"},
        "created_at": {"N": ts}, "updated_at": {"N": ts},
        "state_history": {"L": [{"M": {
            "state": {"S": state}, "timestamp": {"N": ts}, "user": {"S": "Flint"},
            "reason": {"S": "Initial creation" if state == "BUFFER" else "Created from bulk request"},
        }}]},
    }
    item.update(extra)
    return item


def _bat_buffer(ctx, table: str, rid: str) -> None:
    """Step one of the working BAT pattern: create the request in BUFFER (an INSERT event)."""
    ts = f"{time.time():.6f}"
    ctx.client("dynamodb").put_item(TableName=table, Item=_item(
        rid, "BUFFER", ts, buffer_expires_at={"N": f"{time.time() + 300:.6f}"}))


def _bat_advance(ctx, table: str, rid: str, state: str = "IN_PROGRESS") -> None:
    """Step two: the buffer timeout moves it to IN_PROGRESS (a MODIFY event carrying OldImage)."""
    ts = f"{time.time():.6f}"
    ctx.client("dynamodb").update_item(
        TableName=table, Key={"id": {"S": rid}},
        UpdateExpression=("SET #state = :new_state, updated_at = :updated_at, "
                          "state_history = list_append(state_history, :new_history)"),
        ExpressionAttributeNames={"#state": "state"},
        ExpressionAttributeValues={
            ":new_state": {"S": state}, ":updated_at": {"N": ts},
            ":new_history": {"L": [{"M": {
                "state": {"S": state}, "timestamp": {"N": ts}, "user": {"S": "Flint"},
                "reason": {"S": "Buffer timeout expired"}}}]},
        },
    )


def _bulk(ctx, table: str, rid: str) -> None:
    """The bulk regression pattern: written directly in IN_PROGRESS (an INSERT event, no OldImage)."""
    ts = f"{time.time():.6f}"
    ctx.client("dynamodb").put_item(TableName=table, Item=_item(
        rid, "IN_PROGRESS", ts, bulk_request_id={"S": f"bulk-{rid}"},
        description={"S": "Regression request created from bulk request"}))


def _log_lines(ctx, group: str, since_ms: int) -> list[str]:
    """Every handler line in the group since since_ms, paginated, oldest first."""
    logs = ctx.client("logs")
    out: list[tuple[int, str]] = []
    kw = {"logGroupName": group, "filterPattern": _LOG_PATTERN, "startTime": since_ms}
    while True:
        try:
            page = logs.filter_log_events(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
        out += [(e["timestamp"], e["message"]) for e in page.get("events") or []]
        if not page.get("nextToken"):
            return [m for _, m in sorted(out, key=lambda p: p[0])]
        kw["nextToken"] = page["nextToken"]


def _invocations(lines: list[str]) -> list[dict]:
    """Group the handler's lines by Lambda request id (field 3 of the runtime's text format).

    Each entry holds the records of its `Received event` line, its handler lines, and whether the
    `Processed N records, skipped M records` summary — the invocation's last line — is visible.
    """
    by: dict[str, dict] = {}
    for line in lines:
        parts = line.split("\t", 3)
        if len(parts) < 4:
            continue
        rid, text = parts[2], parts[3].strip()
        inv = by.setdefault(rid, {"request_id": rid, "records": [], "lines": [], "done": False})
        if text.startswith("Received event: "):
            inv["records"] = json.loads(text[len("Received event: "):]).get("Records") or []
        else:
            inv["lines"].append(text)
            if text.startswith("Processed ") and " records, skipped " in text:
                inv["done"] = True
    return list(by.values())


def _key_of(record: dict) -> str:
    return (((record.get("dynamodb") or {}).get("Keys") or {}).get("id") or {}).get("S", "")


def _await_invocation(ctx, est: dict, rid: str, event_name: str, since_ms: int) -> dict:
    """Poll until the invocation that received rid's event_name record has logged its summary."""
    deadline = time.monotonic() + _DELIVERY_DEADLINE_S
    seen: list = []
    while True:
        invs = _invocations(_log_lines(ctx, est["group"], since_ms))
        for inv in invs:
            recs = [r for r in inv["records"] if _key_of(r) == rid and r.get("eventName") == event_name]
            if recs and inv["done"]:
                return {**inv, "record": recs[0]}
        seen = [(i["request_id"], [(_key_of(r), r.get("eventName")) for r in i["records"]], i["done"])
                for i in invs]
        assert time.monotonic() < deadline, (
            f"no completed invocation received the {event_name} record for {rid!r} within "
            f"{_DELIVERY_DEADLINE_S}s; invocations seen: {seen!r}")
        time.sleep(4)


def _since_ms() -> int:
    return int(time.time() * 1000) - 60_000


def _reap_log_group(ctx, group: str) -> None:
    """Delete the group and require it to STAY gone for a quiet window.

    delete_function does not remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group. So: re-delete on every
    reappearance until it has been absent for _LOG_QUIET_S, bounded by _LOG_REAP_DEADLINE_S; a
    delete that still fails to converge raises rather than hangs or hides the leak.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_REAP_DEADLINE_S
    quiet_since = None
    while True:
        present = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                   if g["logGroupName"] == group]
        if present:
            quiet_since = None
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        elif quiet_since is None:
            quiet_since = time.monotonic()
        elif time.monotonic() - quiet_since >= _LOG_QUIET_S:
            return
        assert time.monotonic() < deadline, f"log group {group} keeps reappearing"
        time.sleep(4)


def _queue(ctx, kind: str, **attrs) -> dict:
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=_name(ctx, kind),
                           Attributes={k: str(v) for k, v in attrs.items()}, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("sqs").delete_queue(QueueUrl=url),
                                  f"sqs queue {url}"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"url": url, "arn": arn}


def _quiet(fn, what: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException",
                                                   "NoSuchEntity", "AWS.SimpleQueueService.NonExistentQueue",
                                                   "QueueDoesNotExist", "ResourceNotFound"):
            raise


def _error(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _mappings(ctx, fn: str) -> list[dict]:
    lam = ctx.client("lambda")
    out, kw = [], {"FunctionName": fn}
    while True:
        page = lam.list_event_source_mappings(**kw)
        out += page.get("EventSourceMappings") or []
        if not page.get("NextMarker"):
            return out
        kw["Marker"] = page["NextMarker"]


#: The Onyx stream handler. Its metric namespace is read from ONYX_METRIC_NAMESPACE (default
#: "Basalt/Onyx"), because a metric namespace is account-global and every check needs its own
#: series. Its fault is the OldImage guard ahead of the state comparison, which skips an INSERT.
_ONYX_SRC = r'''import json
import os
import logging
from datetime import datetime

# Configure logging
log_level = int(os.environ.get("LOGLEVEL", "20"))
logger = logging.getLogger()
logger.setLevel(log_level)


def handler(event, context):
    """
    Onyx Lambda handler that processes DynamoDB Stream events to trigger Quartz tests.

    Filter logic: Only processes records where OldImage exists AND state changed to IN_PROGRESS.
    """
    logger.debug(f"Received event: {json.dumps(event)}")

    processed_count = 0
    skipped_count = 0

    for record in event.get("Records", []):
        event_name = record.get("eventName")
        event_source = record.get("eventSource", "")

        # Handle SQS retry messages differently
        if event_source == "aws:sqs":
            logger.info("Processing retry message from SQS")
            # Process retry logic here
            processed_count += 1
            continue

        # Get DynamoDB record
        dynamodb_record = record.get("dynamodb", {})

        # Check if OldImage exists
        if "OldImage" not in dynamodb_record:
            logger.debug(
                f"Skipping record - no OldImage present (event type: {event_name})"
            )
            skipped_count += 1
            continue

        old_image = dynamodb_record.get("OldImage", {})
        new_image = dynamodb_record.get("NewImage", {})

        # Extract state values
        old_state = old_image.get("state", {}).get("S", "")
        new_state = new_image.get("state", {}).get("S", "")

        # Check if this is a state change TO IN_PROGRESS
        if new_state == "IN_PROGRESS" and old_state != "IN_PROGRESS":
            request_id = new_image.get("id", {}).get("S", "unknown")
            table_name = (
                record.get("eventSourceARN", "").split("/")[-3]
                if "/" in record.get("eventSourceARN", "")
                else "unknown"
            )

            logger.info(
                f"Processing request {request_id} from table {table_name}: state changed from {old_state} to {new_state}"
            )

            # Simulate triggering Quartz test
            logger.info(f"Triggering Quartz test for request {request_id}")
            processed_count += 1
        else:
            logger.debug(
                f"Skipping record - not a state change to IN_PROGRESS (old: {old_state}, new: {new_state})"
            )
            skipped_count += 1

    logger.info(f"Processed {processed_count} records, skipped {skipped_count} records")

    # Publish metric for skipped records (for CloudWatch alarm)
    if skipped_count > 0:
        try:
            import boto3

            cloudwatch = boto3.client("cloudwatch")
            cloudwatch.put_metric_data(
                Namespace=os.environ.get("ONYX_METRIC_NAMESPACE", "Basalt/Onyx"),
                MetricData=[
                    {
                        "MetricName": "SkippedRecords",
                        "Value": skipped_count,
                        "Unit": "Count",
                        "Timestamp": datetime.utcnow(),
                    }
                ],
            )
        except Exception as e:
            logger.warning(f"Failed to publish skipped records metric: {e}")

    return {
        "statusCode": 200,
        "body": json.dumps({"processed": processed_count, "skipped": skipped_count}),
    }
'''


#: A 5-minute alarm period, and the evaluation lag behind it.
_ALARM_DEADLINE_S = 720
_METRIC_DEADLINE_S = 360


def _skipped_sum(ctx, ns: str, since: float) -> tuple[float, float]:
    """(Sum, SampleCount) of SkippedRecords in ns since `since` (epoch seconds), all periods."""
    import datetime

    start = datetime.datetime.fromtimestamp(since - 600, tz=datetime.timezone.utc)
    end = datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(minutes=5)
    pts = ctx.client("cloudwatch").get_metric_statistics(
        Namespace=ns, MetricName="SkippedRecords", StartTime=start, EndTime=end, Period=60,
        Statistics=["Sum", "SampleCount"])["Datapoints"]
    return sum(p["Sum"] for p in pts), sum(p["SampleCount"] for p in pts)


def _await_sum(ctx, ns: str, since: float, want: float) -> tuple[float, float]:
    deadline = time.monotonic() + _METRIC_DEADLINE_S
    while True:
        got = _skipped_sum(ctx, ns, since)
        if got[0] >= want:
            return got
        assert time.monotonic() < deadline, (
            f"SkippedRecords in {ns!r} sums to {got[0]} after {_METRIC_DEADLINE_S}s, want {want}")
        time.sleep(2)


def _clear_of_period_edge(period_s: int = 300, margin_s: int = 45) -> None:
    """Return once the wall clock is at least margin_s away from the next period boundary.

    A burst of writes that straddles a boundary is split across two datapoints and can sit under
    the threshold in both. This waits on the CLOCK — a condition, bounded by margin_s — not on
    propagation.
    """
    while True:
        if (time.time() % period_s) <= period_s - margin_s:
            return
        time.sleep(2)


def _alarm(ctx, ns: str, threshold: float) -> str:
    """The stack's SkippedRecordsAlarm: Sum over 5 minutes, one period, GreaterThanThreshold."""
    cw = ctx.client("cloudwatch")
    name = _name(ctx, "skipped-alarm")
    cw.put_metric_alarm(
        AlarmName=name, AlarmDescription="Alert when Onyx Lambda skips records",
        Namespace=ns, MetricName="SkippedRecords", Statistic="Sum", Period=300,
        EvaluationPeriods=1, Threshold=threshold, ComparisonOperator="GreaterThanThreshold",
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("cloudwatch").delete_alarms(AlarmNames=[name]),
                                  f"alarm {name}"))
    return name


def _alarm_state(ctx, name: str) -> dict:
    alarms = ctx.client("cloudwatch").describe_alarms(AlarmNames=[name])["MetricAlarms"]
    assert len(alarms) == 1, f"describe_alarms({name!r}) returned {len(alarms)} alarms"
    return alarms[0]


def _await_state(ctx, name: str, leave: str | None = None, reach: str | None = None) -> dict:
    """Poll the alarm until it reaches `reach` (or leaves `leave`); return its description."""
    deadline = time.monotonic() + _ALARM_DEADLINE_S
    while True:
        got = _alarm_state(ctx, name)
        if (reach is not None and got["StateValue"] == reach) or \
                (leave is not None and got["StateValue"] != leave):
            return got
        assert time.monotonic() < deadline, (
            f"alarm {name} is {got['StateValue']!r} after {_ALARM_DEADLINE_S}s "
            f"(want {reach or 'not ' + str(leave)!r})")
        time.sleep(2)


def _history(ctx, name: str) -> list[dict]:
    cw = ctx.client("cloudwatch")
    out, kw = [], {"AlarmName": name, "HistoryItemType": "StateUpdate"}
    while True:
        page = cw.describe_alarm_history(**kw)
        out += [json.loads(h["HistoryData"]) for h in page.get("AlarmHistoryItems") or []]
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
