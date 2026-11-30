"""handler-returning-an-error-shaped-object-reports-no-function-error."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "handler-returning-an-error-shaped-object-reports-no-function-error"
GROUP = "invoke-errors"
SERVICES = ["lambda", "iam"]

CODE = """\
import json


def handler(event, context):
    try:
        raise KeyError(event["missing"])
    except KeyError as exc:
        if event["swallow"]:
            return {"errorType": "KeyError", "errorMessage": repr(exc),
                    "stackTrace": ["  File \\"/var/task/index.py\\", line 6, in handler"]}
        raise
"""


_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(files: dict) -> bytes:
    """A deterministic archive: fixed timestamps and modes, so equal sources give equal bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, body)
    return buf.getvalue()


def _make_role(ctx, iam) -> str:
    """This check's own execution role. It carries no policy: the handlers write no logs, so
    Lambda creates no /aws/lambda/<fn> log group that could outlive the check."""
    name = ctx.unique_name("sim2real-behav-l6-")
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Role"]["Arn"]


def _create_function(ctx, lam, **kwargs) -> dict:
    """CreateFunction retrying ONLY the documented role-propagation refusal; waits until ready."""
    name = kwargs["FunctionName"]
    deadline = time.monotonic() + 90.0
    while True:
        try:
            created = lam.create_function(**kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _ROLE_NOT_READY:
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"CreateFunction kept failing on role propagation: {err!r}")
            time.sleep(3)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_ready(lam, name)
    return created


def _wait_ready(lam, name: str, qualifier: str = "$LATEST", timeout_s: float = 120.0) -> dict:
    """Poll until the function (or one version of it) is Active with its last update Successful."""
    deadline = time.monotonic() + timeout_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name, Qualifier=qualifier)
        if cfg.get("State") == "Failed" or cfg.get("LastUpdateStatus") == "Failed":
            raise AssertionError(
                f"{qualifier} failed: {cfg.get('StateReason')!r} {cfg.get('LastUpdateStatusReason')!r}"
            )
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{qualifier} not ready within {timeout_s}s: State={cfg.get('State')!r} "
                f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}"
            )
        time.sleep(1)


def _raw_invoke(lam, fn: str, event: dict) -> tuple:
    """(StatusCode, FunctionError or None, decoded payload) of one synchronous invoke."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
    return resp["StatusCode"], resp.get("FunctionError"), json.loads(resp["Payload"].read())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A handler that catches its failure and returns an object shaped like Lambda's error payload is
    a success: 200 with no FunctionError and the object verbatim, while re-raising sets Unhandled.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    lam = ctx.client("lambda")
    role = _make_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-behav-errshape-")
    _create_function(ctx, lam, FunctionName=fn, Runtime="python3.12", Handler="index.handler",
                     Role=role, Code={"ZipFile": _zip({"index.py": CODE})}, Timeout=10,
                     Tags={"sim2real": CHECK})
    key = ctx.unique_name("trapdoor-")

    status, error, body = _raw_invoke(lam, fn, {"missing": key, "swallow": True})
    assert (status, error) == (200, None), (
        f"a handler that RETURNED an error-shaped object answered StatusCode={status!r} "
        f"FunctionError={error!r}; only a raised error sets FunctionError, so expected (200, None)"
    )
    assert body == {"errorType": "KeyError", "errorMessage": repr(KeyError(key)),
                    "stackTrace": ['  File "/var/task/index.py", line 6, in handler']}, (
        f"the returned object must pass through verbatim, got {body!r}"
    )

    # Same function, same event except the one flag: re-raising is what Lambda reports as Unhandled.
    status, error, body = _raw_invoke(lam, fn, {"missing": key, "swallow": False})
    assert (status, error) == (200, "Unhandled"), (
        f"the re-raising invoke answered StatusCode={status!r} FunctionError={error!r}, expected "
        f"(200, 'Unhandled')"
    )
    assert (body["errorType"], body["errorMessage"]) == ("KeyError", repr(key)), (
        f"the runtime's error payload must name the raised KeyError and its message {repr(key)!r}, "
        f"got {body!r}"
    )
    assert body["stackTrace"] != ['  File "/var/task/index.py", line 6, in handler'], (
        f"the Unhandled payload must carry the runtime's own stack trace, not the handler's "
        f"hand-written one: {body['stackTrace']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
