"""application-log-level-on-text-format-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-log-level-on-text-format-rejected"
GROUP = "logs"
SERVICES = ["lambda", "logs"]

SOURCE = """\
import logging

log = logging.getLogger()

def handler(event, context):
    log.debug("dbg " + event["k"])
    log.error("err " + event["k"])
    return 1
"""

BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _do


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


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lvl.py", source)
    return buf.getvalue()


def _lambda_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-lvl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=BASIC_EXEC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=BASIC_EXEC), "NoSuchEntity"))
    return arn


def _new_function(lam, **kwargs) -> None:
    """CreateFunction, retried a bounded number of times while the role becomes assumable."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=kwargs["FunctionName"], WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _app_records(logs, group: str, key: str, budget_s: float = 120.0) -> list:
    """JSON application records carrying ``key``, once the ERROR one has arrived."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            evs = logs.filter_log_events(logGroupName=group, filterPattern=f'"{key}"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            evs = []
        docs = []
        for e in evs:
            try:
                docs.append(json.loads(e["message"]))
            except ValueError:
                docs.append({"raw": e["message"]})
        if any(d.get("level") == "ERROR" for d in docs):
            return docs
        time.sleep(3)
    raise AssertionError(f"no ERROR record with {key!r} reached {group} within {budget_s}s")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """An application log level is refused while a function logs in Text format and leaves its
    configuration unchanged; once JSON is set the same level is accepted and filters what the
    function's log group receives.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _lambda_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-xsvc-lvl-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _new_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role, Handler="lvl.handler",
        Code={"ZipFile": _archive(SOURCE)}, MemorySize=128, Timeout=20,
        LoggingConfig={"LogFormat": "Text"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, LoggingConfig={"LogFormat": "Text", "ApplicationLogLevel": "ERROR"}))
    assert got == (
        "InvalidParameterValueException",
        'LogLevel is not supported when LogFormat is set to "Text". Remove LogLevel from your '
        'request or change the LogFormat to "JSON" and try again.',
    ), f"Text with a level gave {got!r}"
    cfg = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert cfg.get("LogFormat") == "Text" and "ApplicationLogLevel" not in cfg, (
        f"the refused update changed LoggingConfig to {cfg!r}"
    )

    lam.update_function_configuration(
        FunctionName=fn, LoggingConfig={"LogFormat": "JSON", "ApplicationLogLevel": "ERROR"})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    cfg = lam.get_function_configuration(FunctionName=fn)["LoggingConfig"]
    assert (cfg.get("LogFormat"), cfg.get("ApplicationLogLevel")) == ("JSON", "ERROR"), (
        f"LoggingConfig after the JSON update was {cfg!r}"
    )

    key = ctx.unique_name("k")
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"k": key}).encode())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r}, FunctionError {resp.get('FunctionError')!r}"
    )
    docs = _app_records(logs, group, key)
    messages = sorted(d.get("message", d.get("raw")) for d in docs)
    assert messages == [f"err {key}"], f"application records for the invocation: {docs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
