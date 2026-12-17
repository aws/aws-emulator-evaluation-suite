"""nodejs-legacy-url-resolve-and-parse-match-node-semantics."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-legacy-url-resolve-and-parse-match-node-semantics"
GROUP = "nodejs-runtime"
SERVICES = ["lambda"]

# The handler applies the legacy url module to whatever pairs and string the event carries.
_SOURCE = (
    "'use strict';\n"
    "const url = require('url');\n"
    "exports.handler = async (event) => ({\n"
    "  resolved: event.pairs.map(([from, to]) => url.resolve(from, to)),\n"
    "  pathname: url.parse(event.target).pathname,\n"
    "  queryValue: url.parse(event.target, true).query[event.key],\n"
    "  major: process.version.split('.')[0],\n"
    "});\n"
)

_EVENT = {
    "pairs": [["/", "#/definitions/a"], ["", "x"], ["/schema", "#a"], ["/a/b", "../c"]],
    "target": "/a?b=1#c",
    "key": "b",
}
_EXPECTED = {
    "resolved": ["/#/definitions/a", "x", "/schema#a", "/c"],
    "pathname": "/a",
    "queryValue": "1",
}
_RUNTIMES = {"nodejs22.x": "v22", "nodejs24.x": "v24"}

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; any error but the named not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` reads in a row find it gone."""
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
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _SOURCE)
    return buf.getvalue()


def _delete_function(ctx, lam, name: str) -> None:
    """Delete the function and poll until a read reports it absent."""
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 900.0) - 30))
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} still readable after its delete")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-urlleg-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", f"role ARN has shape {arn!r}"
    return arn


def _function(ctx, lam, logs, role: str, runtime: str) -> str:
    name = ctx.unique_name("sim2real-urlleg-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=name, Runtime=runtime, Handler="index.handler", Role=role,
                Code={"ZipFile": _zip()}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role is not assumable by Lambda until IAM has propagated it.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: _delete_function(ctx, lam, n),
                             "ResourceNotFoundException"))
    want_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    assert created["FunctionArn"] == want_arn, f"function ARN has shape {created['FunctionArn']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On nodejs22.x and nodejs24.x the legacy url module keeps Node's semantics: resolve() of
    fragments, empty bases and dot segments, and parse() pathname and parsed query values.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _execution_role(ctx)

    for runtime, major in _RUNTIMES.items():
        fn = _function(ctx, lam, logs, role, runtime)
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(_EVENT).encode())
        body = json.loads(resp["Payload"].read())
        assert (resp["StatusCode"], resp.get("FunctionError")) == (200, None), (
            f"{runtime}: invoke answered {resp['StatusCode']!r} with error "
            f"{resp.get('FunctionError')!r}; payload {body!r}"
        )
        assert body.get("major") == major, (
            f"{runtime}: the handler ran on Node {body.get('major')!r}, expected {major!r}"
        )
        got = {k: body.get(k) for k in _EXPECTED}
        assert got == _EXPECTED, f"{runtime}: url results were {got!r}, expected {_EXPECTED!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
