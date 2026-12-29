"""signature-validation-errors-meters-warn-deploys-not-enforce-refusals-rejected."""

from __future__ import annotations

import datetime as dt
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "signature-validation-errors-meters-warn-deploys-not-enforce-refusals-rejected"
GROUP = "code-signing"
SERVICES = ["cloudwatch", "lambda"]

_BASIC_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_METRIC_WAIT_S = 600.0

_SOURCE = "def handler(event, context):\n    return {{\"build\": \"{build}\"}}\n"


@tags(
    "axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An unsigned package refused under an Enforce policy is not counted in SignatureValidationErrors,
    while the same package accepted under Warn is: the metric counts only deploys Lambda let through.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-codesigning.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/monitoring-metrics-types.html
    """
    lam = ctx.client("lambda")
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    signer = ctx.client("signer")
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)

    role_arn = _execution_role(ctx, iam)

    profile_name = ctx.unique_name("sim2real_xsvc_sve_").replace("-", "_")
    profile = signer.put_signing_profile(
        profileName=profile_name, platformId="AWSLambda-SHA384-ECDSA",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: signer.cancel_signing_profile(profileName=profile_name),
        "ResourceNotFoundException",
    ))
    version_arn = profile["profileVersionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:signer:{re.escape(ctx.region)}:{ctx.account}:/signing-profiles/"
        rf"{re.escape(profile_name)}/[A-Za-z0-9]{{10}}",
        version_arn or "",
    ), f"PutSigningProfile returned a profileVersionArn of the wrong shape: {version_arn!r}"
    enforce_csc = _code_signing_config(ctx, lam, version_arn, "Enforce")
    warn_csc = _code_signing_config(ctx, lam, version_arn, "Warn")

    blocked = _function(ctx, lam, logs, role_arn, "sim2real-xsvc-sve-enf-")
    control = _function(ctx, lam, logs, role_arn, "sim2real-xsvc-sve-wrn-")
    _attach(ctx, lam, blocked["FunctionName"], enforce_csc)
    _attach(ctx, lam, control["FunctionName"], warn_csc)
    package = _zip("two")

    # The refusal and the accepted twin deploy go out together, so both reach the metric together;
    # the twin's latency is timed from here, so it spans the deploy as well as the metric delivery.
    deployed_at = time.monotonic()
    code, message = _refusal(
        lambda: lam.update_function_code(FunctionName=blocked["FunctionName"], ZipFile=package)
    )
    accepted = lam.update_function_code(FunctionName=control["FunctionName"], ZipFile=package)
    assert code == "CodeVerificationFailedException", (
        f"an unsigned package under Enforce was refused with {code!r}: {message!r}"
    )
    expected = (
        "Lambda cannot deploy the function. The function or layer might be signed using a "
        "signature that the client is not configured to accept. Check the provided signature "
        f"for {blocked['FunctionArn']}."
    )
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    after_refusal = _settled(lam, blocked["FunctionName"])
    assert after_refusal["CodeSha256"] == blocked["CodeSha256"], (
        f"the refused package replaced the code: {blocked['CodeSha256']!r} -> "
        f"{after_refusal['CodeSha256']!r}"
    )
    assert _invoke(lam, blocked["FunctionName"]) == {"build": "one"}, (
        "the Enforce function no longer runs its original code after the refusal"
    )
    after_accept = _settled(lam, control["FunctionName"])
    assert after_accept["CodeSha256"] == accepted["CodeSha256"] != control["CodeSha256"], (
        f"the Warn deploy did not take effect: {after_accept['CodeSha256']!r}"
    )
    assert _invoke(lam, control["FunctionName"]) == {"build": "two"}, (
        "the Warn function does not run the unsigned package it accepted"
    )

    latency, control_sum = _latency(
        lambda: _metric_sum(cw, control["FunctionName"], since), _METRIC_WAIT_S, ctx,
        start=deployed_at,
    )
    assert control_sum >= 1, f"the Warn deploy metered SignatureValidationErrors {control_sum!r}"
    # A counted refusal would travel the same per-function metric pipeline as the twin deploy issued
    # in the same instant, so it would land within about L of the deploys; holding absence for 3L
    # from the twin's arrival (never under 30 s) leaves that pipeline twice its measured delay.
    seen = _absent_for(lambda: _metric_sum(cw, blocked["FunctionName"], since), latency, ctx)
    assert seen == [], (
        f"the refused Enforce deploy was counted in SignatureValidationErrors: sums {seen!r}"
    )

    # Restore: the identical deploy, once the same config allows it, is accepted and metered.
    lam.update_code_signing_config(
        CodeSigningConfigArn=enforce_csc,
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": "Warn"},
    )
    retried = _retry_while_enforced(
        lambda: lam.update_function_code(FunctionName=blocked["FunctionName"], ZipFile=package)
    )
    assert _settled(lam, blocked["FunctionName"])["CodeSha256"] == retried["CodeSha256"], (
        "the deploy accepted under Warn did not become the function's code"
    )
    assert _invoke(lam, blocked["FunctionName"]) == {"build": "two"}, (
        "the formerly blocked function does not run the package accepted under Warn"
    )
    _, restored_sum = _latency(
        lambda: _metric_sum(cw, blocked["FunctionName"], since), _METRIC_WAIT_S, ctx,
        start=time.monotonic(),
    )
    assert restored_sum >= 1, (
        f"the deploy accepted under Warn metered SignatureValidationErrors {restored_sum!r}"
    )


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _latency(observe, budget_s: float, ctx, *, start: float):
    """``(seconds since start, value)`` once ``observe()`` is truthy, backing off from 2 s to 20 s."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 120.0))
    pause = 2.0
    while True:
        value = observe()
        if value:
            return time.monotonic() - start, value
        if time.monotonic() - start > cap:
            raise AssertionError(f"SignatureValidationErrors had no datapoint within {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _absent_for(observe, latency_s: float, ctx, *, factor: float = 3.0, floor_s: float = 30.0,
                poll_s: float = 15.0) -> list:
    """Every truthy ``observe()`` value over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    left = ctx.time_left()
    if left is not None and left - 120.0 < window:
        raise AssertionError(f"{left:.0f}s left cannot hold the {window:.0f}s absence window")
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        value = observe()
        if value:
            seen.append(value)
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _metric_sum(cw, function_name: str, since) -> float:
    """Total SignatureValidationErrors for one function since ``since``, per-minute datapoints."""
    now = dt.datetime.now(dt.timezone.utc)
    points = cw.get_metric_statistics(
        Namespace="AWS/Lambda", MetricName="SignatureValidationErrors",
        Dimensions=[{"Name": "FunctionName", "Value": function_name}],
        StartTime=since, EndTime=now + dt.timedelta(minutes=2), Period=60, Statistics=["Sum"],
    )["Datapoints"]
    return sum(p["Sum"] for p in points)


def _zip(build: str) -> bytes:
    buf = io.BytesIO()
    entry = zipfile.ZipInfo("index.py", date_time=(2024, 6, 1, 0, 0, 0))
    entry.external_attr = 0o644 << 16
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(entry, _SOURCE.format(build=build))
    return buf.getvalue()


def _refusal(call):
    """(code, message) of a call that must be refused; raises if it succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted but must be refused: {result!r}")


def _retry_while_enforced(call):
    """A config policy change can take a moment to reach deploys; retry only its refusal."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CodeVerificationFailedException" or attempt == 7:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-sve-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn or "",
    ), f"CreateRole returned an ARN of the wrong shape: {arn!r}"
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_ROLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_ROLE_POLICY),
        "NoSuchEntity",
    ))
    return arn


def _code_signing_config(ctx, lam, profile_version_arn: str, policy: str) -> str:
    arn = lam.create_code_signing_config(
        Description=f"sim2real-xsvc {policy} unsigned deploys",
        AllowedPublishers={"SigningProfileVersionArns": [profile_version_arn]},
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": policy},
        Tags={"sim2real": CHECK},
    )["CodeSigningConfig"]["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_code_signing_config(CodeSigningConfigArn=arn),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:"
        r"code-signing-config:csc-[a-z0-9]{17}",
        arn or "",
    ), f"CreateCodeSigningConfig returned an ARN of the wrong shape: {arn!r}"
    return arn


def _function(ctx, lam, logs, role_arn: str, prefix: str) -> dict:
    """A function with unsigned build "one", created before any signing config is attached."""
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip("one")},
                MemorySize=128, Timeout=10, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            assumable = "cannot be assumed by Lambda" not in err.get("Message", "")
            if err["Code"] != "InvalidParameterValueException" or assumable or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException",
    ))
    cfg = _settled(lam, name)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
        cfg.get("FunctionArn") or "",
    ), f"the function reports a FunctionArn of the wrong shape: {cfg.get('FunctionArn')!r}"
    return cfg


def _attach(ctx, lam, function_name: str, csc_arn: str) -> None:
    lam.put_function_code_signing_config(
        FunctionName=function_name, CodeSigningConfigArn=csc_arn,
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function_code_signing_config(FunctionName=function_name),
        "ResourceNotFoundException",
    ))
    got = lam.get_function_code_signing_config(FunctionName=function_name)
    assert got["CodeSigningConfigArn"] == csc_arn, (
        f"{function_name} reports signing config {got.get('CodeSigningConfigArn')!r}"
    )


def _settled(lam, function_name: str, wait_s: float = 120.0) -> dict:
    """The configuration once the function is Active and its last update is Successful."""
    deadline = time.monotonic() + wait_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=function_name)
        if cfg.get("State") == "Failed" or cfg.get("LastUpdateStatus") == "Failed":
            raise AssertionError(f"{function_name} failed: {cfg.get('StateReason')!r}")
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(f"{function_name} did not settle: {cfg.get('State')!r}")
        time.sleep(2)


def _invoke(lam, function_name: str):
    resp = lam.invoke(FunctionName=function_name, Payload=b"{}")
    body = resp["Payload"].read().decode()
    assert "FunctionError" not in resp, f"{function_name} raised: {body[:300]!r}"
    return json.loads(body)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
