"""function-log-filter-to-stream-rejected-until-role-may-put-records."""
from __future__ import annotations

import gzip
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-log-filter-to-stream-rejected-until-role-may-put-records"
GROUP = "logs"
SERVICES = ["iam", "kinesis", "lambda", "logs"]

_UNDELIVERABLE = (
    "Could not deliver test message to specified Kinesis stream. "
    "Check if the given Kinesis stream is in ACTIVE state."
)
_NOT_PERMITTED = (
    "Could not deliver test message to specified Kinesis stream. User: <principal> is not "
    "authorized to perform: kinesis:PutRecord on resource: <stream> because no identity-based "
    "policy allows the kinesis:PutRecord action"
)
_NAMED = re.compile(
    r"User: (?P<principal>arn:\S+) is not authorized to perform: kinesis:PutRecord on "
    r"resource: (?P<stream>arn:\S+) because"
)
_PATTERN = '"REPORT RequestId"'

_FUNCTION = """\
def handle(event, context):
    print("work " + event["n"])
    return {"n": event["n"]}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _placeholders(message: str) -> tuple[str, dict]:
    """The message with its principal and stream ARNs replaced by placeholders, and those ARNs."""
    m = _NAMED.search(message)
    if not m:
        return message, {}
    shaped = message.replace(m["principal"], "<principal>", 1).replace(m["stream"], "<stream>", 1)
    return shaped, {"principal": m["principal"], "stream": m["stream"]}


def _code() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("job.py", _FUNCTION)
    return buf.getvalue()


def _role(ctx, iam, prefix: str, service: str, policy_name: str, statements: list) -> tuple:
    """A role trusted by ``service`` carrying one inline policy; returns ``(name, arn)``."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=policy_name, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy_name), "NoSuchEntity"))
    return name, arn


def _shard_reader(kinesis, stream: str):
    """A callable returning the subscription messages that arrived since its previous call."""
    shard = kinesis.list_shards(StreamName=stream)["Shards"][0]["ShardId"]
    position = {"it": kinesis.get_shard_iterator(
        StreamName=stream, ShardId=shard, ShardIteratorType="TRIM_HORIZON")["ShardIterator"]}

    def read() -> list[dict]:
        page = kinesis.get_records(ShardIterator=position["it"], Limit=1000)
        position["it"] = page["NextShardIterator"]
        return [json.loads(gzip.decompress(r["Data"])) for r in page["Records"]]

    return read


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A subscription filter from a function's log group to a stream is refused while the delivery
    role lacks kinesis:PutRecord; once granted, the same filter delivers only REPORT lines.
    """
    iam = ctx.client("iam")
    kinesis = ctx.client("kinesis")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-kfl-")
    group = f"/aws/lambda/{fn}"
    stream = ctx.unique_name("sim2real-xsvc-kfl-")

    kinesis.create_stream(StreamName=stream, ShardCount=1,
                          StreamModeDetails={"StreamMode": "PROVISIONED"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: kinesis.delete_stream(StreamName=stream),
                             "ResourceNotFoundException"))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    stream_arn = kinesis.describe_stream_summary(
        StreamName=stream)["StreamDescriptionSummary"]["StreamARN"]

    delivery_name, delivery_arn = _role(
        ctx, iam, "sim2real-xsvc-kfd-", "logs.amazonaws.com", "describe-only",
        [{"Effect": "Allow", "Action": "kinesis:DescribeStream", "Resource": stream_arn}])

    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    _, exec_arn = _role(
        ctx, iam, "sim2real-xsvc-kfe-", "lambda.amazonaws.com", "own-logs",
        [{"Effect": "Allow",
          "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
          "Resource": [group_arn, f"{group_arn}:*"]}])

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=exec_arn,
                                Handler="job.handle", Code={"ZipFile": _code()},
                                MemorySize=128, Timeout=15, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in err.get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def put_filter():
        return logs.put_subscription_filter(
            logGroupName=group, filterName="reports", filterPattern=_PATTERN,
            destinationArn=stream_arn, roleArn=delivery_arn)

    # Until IAM lets logs.amazonaws.com assume the new role, the test delivery fails without
    # reaching the permission check; wait through that wording to the refusal graded here.
    for attempt in range(10):
        code, message = _refused(put_filter)
        if (code, message) != ("InvalidParameterException", _UNDELIVERABLE) or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 20))
    shaped, named = _placeholders(message)
    assert (code, shaped) == ("InvalidParameterException", _NOT_PERMITTED), (
        f"a filter whose role may not PutRecord was refused with {(code, shaped)!r}, "
        f"expected ('InvalidParameterException', {_NOT_PERMITTED!r})"
    )
    assert named["stream"] == stream_arn, "the refusal names another resource than the stream"
    assert named["principal"].startswith(
        f"arn:aws:sts::{ctx.account}:assumed-role/{delivery_name}/"), (
        "the refusal names a principal other than a session of the filter's delivery role"
    )
    held = logs.describe_subscription_filters(logGroupName=group)["subscriptionFilters"]
    assert held == [], f"the refused filter was stored: {len(held)} filter(s) on the group"

    iam.put_role_policy(RoleName=delivery_name, PolicyName="put-records", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "kinesis:PutRecord", "Resource": stream_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=delivery_name, PolicyName="put-records"),
        "NoSuchEntity"))
    for attempt in range(10):
        try:
            put_filter()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "InvalidParameterException" and (
                err.get("Message", "") == _UNDELIVERABLE
                or _placeholders(err.get("Message", ""))[0] == _NOT_PERMITTED)
            if not waiting or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_subscription_filter(logGroupName=group, filterName="reports"),
        "ResourceNotFoundException"))

    rids = []
    for n in ("a", "b"):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"n": n}).encode())
        assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
            f"invoke {n!r} answered {resp['StatusCode']!r} with error {resp.get('FunctionError')!r}"
        )
        rids.append(resp["ResponseMetadata"]["RequestId"])

    read = _shard_reader(kinesis, stream)
    data: list[dict] = []
    deadline = time.monotonic() + 120
    while True:
        data.extend(m for m in read() if m.get("messageType") == "DATA_MESSAGE")
        delivered = {e["id"]: e for m in data for e in m["logEvents"]}
        named = {rid for rid in rids for e in delivered.values()
                 if e["message"].startswith(f"REPORT RequestId: {rid}\t")}
        if named == set(rids):
            break
        assert time.monotonic() < deadline, (
            f"the stream held REPORT lines for {len(named)} of {len(rids)} requests after 120 s"
        )
        time.sleep(2)

    for m in data:
        assert (m["logGroup"], m["owner"], m["subscriptionFilters"]) == (
            group, ctx.account, ["reports"]), (
            "a delivered message names another group, owner or filter list than this filter's"
        )
    others = [e["message"][:40] for e in delivered.values()
              if not e["message"].startswith("REPORT RequestId: ")]
    assert others == [], f"lines the pattern does not match reached the stream: {others!r}"
    per_request = {rid: sum(1 for e in delivered.values()
                            if e["message"].startswith(f"REPORT RequestId: {rid}\t"))
                   for rid in rids}
    assert set(per_request.values()) == {1}, (
        f"distinct REPORT events per request were {sorted(per_request.values())!r}, expected 1 each"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
