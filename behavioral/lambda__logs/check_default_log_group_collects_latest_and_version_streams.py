"""default-log-group-collects-latest-and-version-streams."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-log-group-collects-latest-and-version-streams"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

_SOURCE = """
def handler(event, context):
    print("emitted-by " + event["tag"])
    return {"tag": event["tag"]}
"""


def _teardown(undo, *gone: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 4.0,
                    budget_s: float = 40.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent, raising past the budget."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _lambda_role(ctx) -> str:
    """A role Lambda may assume, holding only the managed basic execution policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-dlg-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = f"arn:{arn.split(':')[1]}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    # A new role is not assumable at once; Lambda refuses it until IAM has propagated.
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _zip(_SOURCE)},
                                Timeout=30, MemorySize=128, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _emitted(logs, group: str) -> dict:
    """``{tag: logStreamName}`` for every handler line in ``group``; empty while it is absent."""
    found = {}
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"emitted-by"')
        for page in pages:
            for ev in page["events"]:
                tag = ev["message"].strip().split(" ", 1)[1]
                found[tag] = ev["logStreamName"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A function with no log configuration writes to /aws/lambda/<name>, one stream per
    qualifier: $LATEST output lands in a [$LATEST] stream and version 1 output in a [1] stream.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-xsvc-dlg-")
    group = f"/aws/lambda/{fn}"

    role_arn = _lambda_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(ctx, lam, fn, role_arn)

    cfg = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert cfg.get("LogGroup") == group, f"LoggingConfig.LogGroup is {cfg.get('LogGroup')!r}, expected {group!r}"
    assert cfg.get("LogFormat") == "Text", f"LoggingConfig.LogFormat is {cfg.get('LogFormat')!r}, expected 'Text'"

    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"first published version is {version!r}, expected '1'"
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, Qualifier=version,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    days = {datetime.datetime.now(datetime.timezone.utc).strftime("%Y/%m/%d")}
    for qualifier, tag in (("$LATEST", "latest-call"), (version, "version-call")):
        resp = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=json.dumps({"tag": tag}))
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"invoking {qualifier!r} failed: {body!r}"
        assert body == {"tag": tag}, f"invoking {qualifier!r} returned {body!r}"
    days.add(datetime.datetime.now(datetime.timezone.utc).strftime("%Y/%m/%d"))

    deadline = time.monotonic() + 120
    streams = _emitted(logs, group)
    while not {"latest-call", "version-call"} <= set(streams):
        assert time.monotonic() < deadline, f"handler lines in {group!r} after 120s: {streams!r}"
        time.sleep(3)
        streams = _emitted(logs, group)

    for tag, label in (("latest-call", "[$LATEST]"), ("version-call", f"[{version}]")):
        stream = streams[tag]
        m = re.fullmatch(r"(\d{4}/\d{2}/\d{2})/(\[[^\]]+\])([0-9a-f]{32})", stream)
        assert m, f"stream for {tag!r} is named {stream!r}, not <yyyy/mm/dd>/[qualifier]<32 hex>"
        assert m.group(2) == label, f"stream for {tag!r} carries {m.group(2)!r}, expected {label!r}"
        assert m.group(1) in days, f"stream date {m.group(1)!r} is not the UTC invoke date {sorted(days)!r}"
    assert streams["latest-call"] != streams["version-call"], (
        f"$LATEST and version {version} output share one stream {streams['latest-call']!r}")

    listed = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=group) for g in page["logGroups"]]
    assert listed == [group], f"log groups under prefix {group!r}: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
