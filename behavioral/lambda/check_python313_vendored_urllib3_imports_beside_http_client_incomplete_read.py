"""python313-vendored-urllib3-imports-beside-http-client-incomplete-read."""
from __future__ import annotations

import io
import json
import pathlib
import re
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "python313-vendored-urllib3-imports-beside-http-client-incomplete-read"
GROUP = "deployment-packages"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# The URL is only parsed by the packaged library, never dialed.
_SOURCE = '''import http.client
from http.client import IncompleteRead

import urllib3


def handler(event, context):
    parsed = urllib3.util.parse_url(event["url"])
    sample = IncompleteRead(b"ab", 3)
    return {
        "version": urllib3.__version__,
        "module_file": urllib3.__file__,
        "is_http_exception": issubclass(IncompleteRead, http.client.HTTPException),
        "urllib3_wraps_it": issubclass(urllib3.exceptions.IncompleteRead, IncompleteRead),
        "partial": sample.partial.decode(),
        "expected": sample.expected,
        "host": parsed.host,
        "port": parsed.port,
    }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 6, interval_s: float = 5.0,
                    budget_s: float = 300.0) -> None:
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


def _budget(ctx, want_s: float, floor_s: float = 20.0) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(floor_s, min(want_s, left - 60.0))


def _package() -> tuple[bytes, str]:
    """The handler plus the runner's own installed urllib3 copied in, and that copy's version."""
    import urllib3

    root = pathlib.Path(urllib3.__file__).parent
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
        for path in sorted(root.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                zf.write(path, "urllib3/" + path.relative_to(root).as_posix())
    return buf.getvalue(), urllib3.__version__


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-vendor-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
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
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _wait_active(ctx, lam, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        if cfg.get("State") == "Failed":
            raise AssertionError(f"function went to Failed: {cfg.get('StateReasonCode')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"function never reached Active; last State {cfg.get('State')!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A python3.13 function that bundles urllib3 2.x imports the bundled copy from its package
    beside http.client's IncompleteRead, which stays an HTTPException, and Invoke returns 200.
    """
    package, version = _package()
    if version.split(".")[0] != "2":
        raise RequiredToolMissing([f"python module urllib3 2.x (the runner has {version})"])
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _exec_role(ctx, iam)
    fn = ctx.unique_name("sim2real-vendor-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _create_function(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": package}, Timeout=15, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:" + re.escape(fn),
                        created["FunctionArn"]), (
        f"CreateFunction returned an ARN of unexpected shape: {created['FunctionArn']!r}"
    )
    _wait_active(ctx, lam, fn)

    out = lam.invoke(FunctionName=fn,
                     Payload=json.dumps({"url": "https://example.com:8443/path?q=1"}).encode())
    payload = out["Payload"].read()
    assert out["StatusCode"] == 200, f"Invoke StatusCode {out['StatusCode']!r}"
    assert "FunctionError" not in out, (
        f"handler failed ({out.get('FunctionError')!r}): {payload[:300]!r}"
    )
    result = json.loads(payload)
    assert result == {
        "version": version,
        "module_file": "/var/task/urllib3/__init__.py",
        "is_http_exception": True,
        "urllib3_wraps_it": True,
        "partial": "ab",
        "expected": 3,
        "host": "example.com",
        "port": 8443,
    }, f"handler returned {result!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
