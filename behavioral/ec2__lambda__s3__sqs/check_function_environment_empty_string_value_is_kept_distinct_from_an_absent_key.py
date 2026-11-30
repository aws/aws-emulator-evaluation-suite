"""function-environment-empty-string-value-is-kept-distinct-from-an-absent-key."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-environment-empty-string-value-is-kept-distinct-from-an-absent-key"
GROUP = "function-config"
SERVICES = ["lambda", "iam"]

CODE = """\
import os


def handler(event, context):
    return {
        "prefix_set": "ANALYTICS_S3_PREFIX" in os.environ,
        "prefix": os.environ.get("ANALYTICS_S3_PREFIX"),
        "bucket": os.environ.get("ANALYTICS_S3_BUCKET"),
        "region_set": "ANALYTICS_S3_REGION" in os.environ,
    }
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


def _invoke(lam, target: str, **kwargs):
    """A synchronous invoke that must succeed: returns (ExecutedVersion, decoded body)."""
    resp = lam.invoke(FunctionName=target, Payload=b"{}", **kwargs)
    payload = resp["Payload"].read()
    assert resp["StatusCode"] == 200, f"invoke of {kwargs or target!r} returned {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"invoke reported FunctionError={resp.get('FunctionError')!r}: {payload!r}"
    )
    return resp.get("ExecutedVersion"), json.loads(payload)


def _error(fn):
    """(code, message, http status) of the ClientError ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    if isinstance(result, dict) and hasattr(result.get("Payload"), "read"):
        result = {**result, "Payload": result["Payload"].read()}
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")



@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An environment variable set to the empty string is stored and delivered as a key whose value is
    "", not dropped: the handler sees it set, unlike a key never declared or later removed.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Environment.html
    """
    lam = ctx.client("lambda")
    role = _make_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-behav-envempty-")
    bucket = ctx.unique_name("sim2real-scn-analytics-")
    declared = {"ANALYTICS_S3_BUCKET": bucket, "ANALYTICS_S3_PREFIX": ""}
    created = _create_function(ctx, lam, FunctionName=fn, Runtime="python3.12",
                               Handler="index.handler", Role=role,
                               Code={"ZipFile": _zip({"index.py": CODE})}, Timeout=10,
                               Environment={"Variables": dict(declared)},
                               Tags={"sim2real": CHECK})
    assert created["Environment"]["Variables"] == declared, (
        f"CreateFunction echoed Variables {created['Environment']['Variables']!r}, sent {declared!r}"
    )

    stored = lam.get_function_configuration(FunctionName=fn)["Environment"]["Variables"]
    assert stored == declared, (
        f"GetFunctionConfiguration reads Variables {stored!r}; the empty-string ANALYTICS_S3_PREFIX "
        f"must be kept as a key with value '', expected {declared!r}"
    )

    _, seen = _invoke(lam, fn)
    assert seen == {"prefix_set": True, "prefix": "", "bucket": bucket, "region_set": False}, (
        f"the handler saw {seen!r}; ANALYTICS_S3_PREFIX must be present with value '' and the "
        f"undeclared ANALYTICS_S3_REGION absent"
    )

    # Contrast leg: removing the key makes it absent, which the empty value above was not.
    lam.update_function_configuration(
        FunctionName=fn, Environment={"Variables": {"ANALYTICS_S3_BUCKET": bucket}})
    _wait_ready(lam, fn)
    _, removed = _invoke(lam, fn)
    assert removed == {"prefix_set": False, "prefix": None, "bucket": bucket,
                       "region_set": False}, (
        f"after the update dropped ANALYTICS_S3_PREFIX the handler saw {removed!r}; the key must "
        f"now be absent rather than empty"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
