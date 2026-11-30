"""create-function-log-format-outside-enum-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-log-format-outside-enum-rejected"
GROUP = "logging-config"
SERVICES = ["lambda"]

_SOURCE = """
import logging

log = logging.getLogger()
log.setLevel(logging.INFO)


def handler(event, context):
    log.info(event["note"])
    return {"noted": event["note"]}
"""

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _gone_ok(undo, *absent_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise when the budget ends."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lfmt-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_gone_ok(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs) -> dict:
    """CreateFunction, waiting out a just-created role that Lambda cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)  # IAM propagation exposes no condition to poll
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _until_active(lam, name: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return cfg
        assert cfg["State"] == "Pending", f"function reached state {cfg['State']!r}, not Active"
        assert time.monotonic() < deadline, "function still Pending after 120s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a LoggingConfig.LogFormat outside {JSON, Text}, lower-case json too,
    creating nothing; the legal JSON neighbour creates a function whose log lines are JSON objects.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _own_role(ctx)
    fn = ctx.unique_name("sim2real-lfmt-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    common = dict(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=15, Tags={"sim2real": CHECK},
    )

    for bad in ("YAML", "json"):
        got = _refusal(lambda b=bad: lam.create_function(LoggingConfig={"LogFormat": b}, **common))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'loggingConfig.logFormat' failed to "
            "satisfy constraint: Member must satisfy enum value set: [JSON, Text]",
        )
        assert got == want, f"LogFormat {bad!r} was answered {got!r}, expected {want!r}"

    missing = _refusal(lambda: lam.get_function(FunctionName=fn))
    want_missing = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}",
    )
    assert missing == want_missing, (
        f"after the refused creates, GetFunction answered {missing!r}, expected {want_missing!r}"
    )

    created = _create_when_role_assumable(lam, LoggingConfig={"LogFormat": "JSON"}, **common)
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    assert created["LoggingConfig"]["LogFormat"] == "JSON", (
        f"CreateFunction echoed LoggingConfig {created.get('LoggingConfig')!r}"
    )
    cfg = _until_active(lam, fn)
    assert cfg["LoggingConfig"]["LogFormat"] == "JSON", (
        f"GetFunctionConfiguration read LoggingConfig {cfg.get('LoggingConfig')!r}"
    )

    note = ctx.unique_name("note-")
    out = lam.invoke(FunctionName=fn, LogType="Tail",
                     Payload=json.dumps({"note": note}).encode())
    assert "FunctionError" not in out, f"invoke reported FunctionError {out.get('FunctionError')!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"noted": note}, f"invoke returned {body!r}"

    tail = base64.b64decode(out["LogResult"]).decode("utf-8", "replace")
    records = []
    for line in tail.splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except ValueError:
                raise AssertionError(f"a log line under LogFormat JSON is not JSON: {line!r}")
    app = [r for r in records if isinstance(r, dict) and r.get("message") == note]
    assert len(app) == 1, f"expected one JSON application record carrying the note, got {records!r}"
    assert app[0].get("level") == "INFO", f"the application record has level {app[0].get('level')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
