"""create-function-kms-key-arn-over-10000-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-kms-key-arn-over-10000-chars-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'marker': os.environ.get('PROBE_MARKER')}\n"
)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-kmslen-")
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
    return arn


def _create_when_role_assumable(lam, **kwargs):
    """CreateFunction, retrying only the not-yet-assumable role refusal of a fresh role."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 16))  # IAM propagation exposes no condition to poll
    raise AssertionError("the new execution role never became assumable by Lambda")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a KMSKeyArn of 10001 characters and creates nothing, while the empty
    KMSKeyArn at the lower bound selects the default key and the function serves its environment.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx)
    marker = ctx.unique_name("marker-")

    control = ctx.unique_name("sim2real-behav-kmslen-ok-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{control}"))
    _create_when_role_assumable(
        lam, FunctionName=control, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
        Environment={"Variables": {"PROBE_MARKER": marker}}, KMSKeyArn="",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=control),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=control, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    config = lam.get_function_configuration(FunctionName=control)
    assert "KMSKeyArn" not in config, (
        f"an empty KMSKeyArn should leave the function on the default key, got "
        f"KMSKeyArn={config.get('KMSKeyArn')!r}"
    )
    assert config["Environment"]["Variables"] == {"PROBE_MARKER": marker}, (
        f"environment read back as {config['Environment']!r}"
    )
    out = lam.invoke(FunctionName=control, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the control function failed: {body!r}"
    assert body == {"marker": marker}, f"the function saw environment {body!r}, expected {marker!r}"

    refused = ctx.unique_name("sim2real-behav-kmslen-no-")
    prefix = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"
    too_long = prefix + "k" * (10001 - len(prefix))
    assert len(too_long) == 10001, f"built a key ARN of {len(too_long)} characters"

    def _create_refused():
        made = lam.create_function(
            FunctionName=refused, Runtime="python3.13", Role=role_arn, Handler="index.handler",
            Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
            Environment={"Variables": {"PROBE_MARKER": marker}}, KMSKeyArn=too_long,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=refused),
                                 "ResourceNotFoundException"))
        return made

    got = _refusal(_create_refused)
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'kMSKeyArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 10000",
    ), f"a 10001-character KMSKeyArn was refused with {got[0]!r}: {got[1][:300]!r}"

    gone = _refusal(lambda: lam.get_function(FunctionName=refused))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused}",
    ), f"after the refused create, GetFunction answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
