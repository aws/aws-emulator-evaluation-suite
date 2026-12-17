"""unhandled-error-payload-orders-members-per-runtime."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unhandled-error-payload-orders-members-per-runtime"
GROUP = "invoke"
SERVICES = ["lambda"]

_NODE_SRC = """\
export const handler = async () => {
  throw new Error('test failure');
};
"""

_PY_SRC = """\
def handler(event, context):
    raise ValueError("bad value " + event["tag"])
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ROLE_ARN = re.compile(r"^arn:[a-z-]+:iam::\d{12}:role/sim2real-err-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(name: str, source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, source)
    return buf.getvalue()


def _drop_function(lam, name: str, budget_s: float = 60.0) -> None:
    """Delete the function, then read until Lambda reports it gone."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable {budget_s}s after its delete")
        time.sleep(2)


def _make_function(ctx, lam, role_arn: str, runtime: str, filename: str, source: str) -> str:
    name = ctx.unique_name("sim2real-err-")
    kwargs = dict(
        FunctionName=name, Runtime=runtime, Role=role_arn, Handler=filename.split(".")[0] + ".handler",
        Code={"ZipFile": _zip(filename, source)}, MemorySize=128, Timeout=15,
        Tags={"sim2real": CHECK},
    )
    # A new role is not assumable by Lambda until IAM propagates it.
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assumed" not in msg:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda n=name: _drop_function(lam, n))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _ordered(raw: bytes) -> list:
    return json.loads(raw, object_pairs_hook=lambda pairs: pairs)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An unhandled throw returns 200 with FunctionError Unhandled and a runtime-specific error
    document: Node.js orders errorType, errorMessage, trace; Python orders errorMessage,
    errorType, requestId, stackTrace.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/nodejs-exceptions.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/python-exceptions.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-err-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert _ROLE_ARN.match(role_arn), f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"

    node_fn = _make_function(ctx, lam, role_arn, "nodejs22.x", "index.mjs", _NODE_SRC)
    py_fn = _make_function(ctx, lam, role_arn, "python3.12", "app.py", _PY_SRC)

    node = lam.invoke(FunctionName=node_fn, Payload=b"{}")
    node_raw = node["Payload"].read()
    assert node["StatusCode"] == 200, f"Node.js invoke status {node['StatusCode']!r}, expected 200"
    assert node.get("FunctionError") == "Unhandled", (
        f"Node.js FunctionError {node.get('FunctionError')!r}, expected 'Unhandled'"
    )
    prefix = b'{"errorType":"Error","errorMessage":"test failure","trace":['
    assert node_raw.startswith(prefix), f"Node.js error payload begins {node_raw[:120]!r}"
    node_pairs = _ordered(node_raw)
    assert [k for k, _ in node_pairs] == ["errorType", "errorMessage", "trace"], (
        f"Node.js error members are {[k for k, _ in node_pairs]!r}"
    )
    trace = dict(node_pairs)["trace"]
    assert isinstance(trace, list) and trace and trace[0] == "Error: test failure", (
        f"Node.js trace should open with the error line, got {trace[:2]!r}"
    )

    tag = ctx.unique_name("t")
    py = lam.invoke(FunctionName=py_fn, Payload=json.dumps({"tag": tag}).encode())
    py_raw = py["Payload"].read()
    assert py["StatusCode"] == 200, f"Python invoke status {py['StatusCode']!r}, expected 200"
    assert py.get("FunctionError") == "Unhandled", (
        f"Python FunctionError {py.get('FunctionError')!r}, expected 'Unhandled'"
    )
    py_pairs = _ordered(py_raw)
    keys = [k for k, _ in py_pairs]
    assert keys == ["errorMessage", "errorType", "requestId", "stackTrace"], (
        f"Python error members are {keys!r}; payload {py_raw[:200]!r}"
    )
    body = dict(py_pairs)
    assert body["errorMessage"] == f"bad value {tag}", f"errorMessage {body['errorMessage']!r}"
    assert body["errorType"] == "ValueError", f"errorType {body['errorType']!r}"
    assert _UUID.match(body["requestId"]), f"requestId has no request-id shape: {body['requestId']!r}"
    assert body["requestId"] == py["ResponseMetadata"]["RequestId"], (
        "the payload's requestId is not the invocation's request id"
    )
    frames = body["stackTrace"]
    assert isinstance(frames, list) and frames and all(isinstance(f, str) for f in frames), (
        f"stackTrace should be a list of frame strings, got {frames!r}"
    )
    assert any("app.py" in f and "handler" in f for f in frames), (
        f"stackTrace names no frame of the handler: {frames!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
