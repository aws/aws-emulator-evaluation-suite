"""nodejs-abort-signal-timeout-aborts-with-timeout-error-reason."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-abort-signal-timeout-aborts-with-timeout-error-reason"
GROUP = "nodejs-runtime"
SERVICES = ["lambda"]

_RUNTIMES = ("nodejs22.x", "nodejs24.x")
_MEMORY_MB = 128
_HANDLER = """\
import { setTimeout as sleep } from 'node:timers/promises';

export const handler = async () => {
  const kind = typeof AbortSignal.timeout;
  const signal = AbortSignal.timeout(50);
  const abortedAtOnce = signal.aborted;
  let abortEvents = 0;
  signal.addEventListener('abort', () => { abortEvents += 1; });
  await sleep(200);
  const reason = signal.reason;
  let thrownName = null;
  try { signal.throwIfAborted(); } catch (e) { thrownName = e.name; }
  return {
    kind, abortedAtOnce, aborted: signal.aborted, abortEvents,
    reasonName: reason.name, reasonMessage: reason.message, reasonCode: reason.code,
    reasonIsDomException: reason instanceof DOMException, thrownName,
    version: process.version,
  };
};
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On nodejs22.x and nodejs24.x, AbortSignal.timeout(50) is unaborted at once and, 200 ms later,
    aborted once with a TimeoutError DOMException reason that throwIfAborted rethrows.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    role_arn = _role(ctx)
    package = _zip({"index.mjs": _HANDLER})
    for runtime in _RUNTIMES:
        out = _invoke(ctx, _function(ctx, role_arn, runtime, package), runtime)
        assert out["version"].startswith(_major(runtime)), (
            f"{runtime}: process.version is {out['version']!r}")
        assert out["kind"] == "function", f"{runtime}: typeof AbortSignal.timeout {out['kind']!r}"
        assert out["abortedAtOnce"] is False, (
            f"{runtime}: the signal read aborted={out['abortedAtOnce']!r} right after creation")
        assert out["aborted"] is True, f"{runtime}: aborted={out['aborted']!r} after 200 ms"
        assert out["abortEvents"] == 1, (
            f"{runtime}: the abort event fired {out['abortEvents']!r} times, expected once")
        assert out["reasonName"] == "TimeoutError", (
            f"{runtime}: reason.name is {out['reasonName']!r}")
        assert out["reasonMessage"] == "The operation was aborted due to timeout", (
            f"{runtime}: reason.message is {out['reasonMessage']!r}")
        assert out["reasonCode"] == 23, f"{runtime}: reason.code is {out['reasonCode']!r}"
        assert out["reasonIsDomException"] is True, (
            f"{runtime}: the reason is not a DOMException: {out['reasonIsDomException']!r}")
        assert out["thrownName"] == "TimeoutError", (
            f"{runtime}: throwIfAborted threw {out['thrownName']!r}")


def _wait_s(ctx, floor_s: float, cap_s: float) -> float:
    """A wait bound under what the runner leaves the check, never below ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 30.0))


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the resource's own ``not_found`` codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _zip(files: dict) -> bytes:
    """A deployment package holding ``files`` (path -> text), each world-readable."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in sorted(files.items()):
            info = zipfile.ZipInfo(path, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, text.encode("utf-8"))
    return buf.getvalue()


def _role(ctx) -> str:
    """An execution role Lambda may assume, with no permissions: the functions need none."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-njs-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for role {name!r}")
    return arn


def _gone(lam, name: str, budget_s: float) -> None:
    """Delete function ``name`` and wait until GetFunction reports it not found."""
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
        time.sleep(1)


def _function(ctx, role_arn: str, runtime: str, package: bytes) -> str:
    """A function of ``runtime`` from ``package``, created once the new role is assumable, Active."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-njs-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}", _wait_s(ctx, 10, 60)))
    args = {"FunctionName": name, "Runtime": runtime, "Handler": "index.handler",
            "Role": role_arn, "Code": {"ZipFile": package}, "Timeout": 20,
            "MemorySize": _MEMORY_MB, "Tags": {"sim2real": CHECK}}
    arn = None
    for attempt in range(10):
        try:
            arn = lam.create_function(**args)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago is refused until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert arn is not None, f"CreateFunction kept refusing the new execution role for {name!r}"
    ctx.on_cleanup(lambda n=name: _gone(lam, n, _wait_s(ctx, 10, 60)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{re.escape(name)}", arn), (
        f"CreateFunction returned a FunctionArn of unexpected shape for {name!r}")
    deadline = time.monotonic() + _wait_s(ctx, 30, 120)
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] in ("Active", "Failed"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still {conf['State']!r} at its deadline")
        time.sleep(1)
    assert conf["State"] == "Active", (
        f"{runtime} function ended {conf['State']!r}: {conf.get('StateReasonCode')!r}")
    assert conf["Runtime"] == runtime, f"function reports runtime {conf['Runtime']!r}"
    return name


def _invoke(ctx, name: str, runtime: str) -> dict:
    """One RequestResponse invoke: StatusCode 200, no function error, the JSON payload."""
    resp = ctx.client("lambda").invoke(FunctionName=name, InvocationType="RequestResponse",
                                       Payload=b"{}")
    body = resp["Payload"].read().decode("utf-8")
    assert resp["StatusCode"] == 200, f"{runtime}: Invoke StatusCode {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"{runtime}: the handler failed ({resp.get('FunctionError')!r}): {body[:250]!r}")
    assert resp["ExecutedVersion"] == "$LATEST", (
        f"{runtime}: ExecutedVersion {resp['ExecutedVersion']!r}, expected '$LATEST'")
    return json.loads(body)


def _major(runtime: str) -> str:
    return "v" + runtime[len("nodejs"):-len(".x")] + "."


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
