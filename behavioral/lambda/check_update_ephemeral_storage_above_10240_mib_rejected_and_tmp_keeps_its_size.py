"""update-ephemeral-storage-above-10240-mib-rejected-and-tmp-keeps-its-size."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ephemeral-storage-above-10240-mib-rejected-and-tmp-keeps-its-size"
GROUP = "configuration-limits"
SERVICES = ["lambda", "iam"]

_MAX_MIB = 10240
_OVER_MIB = _MAX_MIB + 1
_DEFAULT_MIB = 512
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_SOURCE = (
    "import os\n"
    "def measure(event, context):\n"
    "    st = os.statvfs('/tmp')\n"
    "    return {'tmp_bytes': st.f_blocks * st.f_frsize}\n"
)


def _bundle() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("disk.py", _SOURCE)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
            time.sleep(2)


def _ready(lam, fn: str) -> dict:
    """The configuration once the function is Active and no update is in flight."""
    deadline = time.monotonic() + 120
    while True:
        conf = lam.get_function_configuration(FunctionName=fn)
        if conf.get("State") == "Failed" or conf.get("LastUpdateStatus") == "Failed":
            raise AssertionError(f"function reached a failed state: {conf.get('StateReason')!r}")
        if conf.get("State") == "Active" and conf.get("LastUpdateStatus") in (None, "Successful"):
            return conf
        if time.monotonic() > deadline:
            raise AssertionError(f"function never became ready: {conf.get('State')!r}/{conf.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _tmp_mib(lam, fn: str) -> float:
    """The size of /tmp, in MiB, as the handler's own filesystem reports it."""
    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"handler failed: {body!r}"
    return body["tmp_bytes"] / (1024 * 1024)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Raising a function's ephemeral storage to 10240 MiB grows the /tmp its handler sees; 10241 MiB
    is refused, the configuration keeps 10240 and /tmp keeps the size it had.
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-ephemeral-storage.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-behav-eph-r-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-eph-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    code = _bundle()
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=arn,
                                Handler="disk.measure", Code={"ZipFile": code},
                                Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a new role is not assumable by Lambda until IAM propagates it
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    conf = _ready(lam, fn)
    assert conf["EphemeralStorage"] == {"Size": _DEFAULT_MIB}, (
        f"a new function's ephemeral storage reads {conf['EphemeralStorage']!r}")
    small = _tmp_mib(lam, fn)
    # the filesystem reports a little more than the configured size, never less
    assert _DEFAULT_MIB <= small <= _DEFAULT_MIB * 1.05, f"/tmp holds {small!r} MiB at {_DEFAULT_MIB}"

    lam.update_function_configuration(FunctionName=fn, EphemeralStorage={"Size": _MAX_MIB})
    conf = _ready(lam, fn)
    assert conf["EphemeralStorage"] == {"Size": _MAX_MIB}, (
        f"after setting {_MAX_MIB} MiB the ephemeral storage reads {conf['EphemeralStorage']!r}")
    large = _tmp_mib(lam, fn)
    assert _MAX_MIB <= large <= _MAX_MIB * 1.05, f"/tmp holds {large!r} MiB at {_MAX_MIB}"

    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, EphemeralStorage={"Size": _OVER_MIB}))
    want = ("ValidationException",
            "'EphemeralStorage.Size' value failed to satisfy constraint: "
            f"Member must have value less than or equal to {_MAX_MIB}")
    assert got == want, f"EphemeralStorage={_OVER_MIB}: expected {want!r}, got {got!r}"

    conf = _ready(lam, fn)
    assert conf["EphemeralStorage"] == {"Size": _MAX_MIB}, (
        f"after the refused update the ephemeral storage reads {conf['EphemeralStorage']!r}")
    after = _tmp_mib(lam, fn)
    assert after == large, f"/tmp moved from {large!r} to {after!r} MiB after the refused update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
