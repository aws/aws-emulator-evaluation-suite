"""timeout-update-leaves-role-version-and-absent-dlq-untouched."""

from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "timeout-update-leaves-role-version-and-absent-dlq-untouched"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_ROLE_ASSUMABLE_DEADLINE_S = 600

_STUB = "exports.handler = async () => { return; };\n"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The execution role, the unpublished $LATEST version, the two environment variables and the
    still-absent DLQ all agree with an independent GetFunctionConfiguration read, and updating only
    the timeout leaves every one of them exactly as it was.
    """
    lam = ctx.client("lambda")
    bucket = ctx.unique_name("sim2real-scn-images-")
    table = ctx.unique_name("sim2real-scn-labels-")

    role_arn = _role(ctx)
    fn = ctx.unique_name("sim2real-scn-rekfn-")
    created = _create(ctx, lam, fn, role_arn, {"BUCKET_NAME": bucket, "TABLE_NAME": table})

    assert created["State"] in ("Pending", "Active"), (
        f"a new function starts Pending or Active; CreateFunction reported {created['State']!r}"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    cfg = lam.get_function_configuration(FunctionName=fn)

    assert cfg["State"] == "Active", (
        f"the function must reach the terminal state Active; got {cfg['State']!r} "
        f"({cfg.get('StateReason')!r})"
    )
    assert cfg["Runtime"] == "nodejs22.x", (
        f"the declared runtime must survive; got {cfg['Runtime']!r}"
    )
    assert cfg["Handler"] == "index.handler", (
        f"the declared handler must survive; got {cfg['Handler']!r}"
    )
    assert cfg["Timeout"] == 60, (
        f"the declared 60 s timeout must survive; got {cfg['Timeout']!r}"
    )
    assert cfg["Environment"]["Variables"] == {"BUCKET_NAME": bucket, "TABLE_NAME": table}, (
        f"both environment variables must round-trip exactly, with no extras injected; got "
        f"{cfg['Environment']!r}"
    )
    assert cfg["Role"] == role_arn, (
        f"an independent GetFunctionConfiguration read must agree with CreateFunction on the "
        f"execution role ARN; got {cfg['Role']!r}"
    )
    assert cfg["Version"] == "$LATEST", (
        f"an unpublished function reports the $LATEST pseudo-version on an independent read, not "
        f"only in the CreateFunction response; got {cfg['Version']!r}"
    )
    assert "DeadLetterConfig" not in cfg, (
        f"no DLQ was declared, so the key is absent rather than empty; got {sorted(cfg)!r}"
    )

    # An update to ONE field must not disturb any of the others, including the ones that were
    # never sent and so are still carrying a default or an absence.
    lam.update_function_configuration(FunctionName=fn, Timeout=45)
    updated = _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                    lambda c: c["Timeout"] == 45 and c["LastUpdateStatus"] == "Successful",
                    description=f"function {fn} reports the updated 45 s timeout")
    assert updated["Timeout"] == 45, f"the updated timeout must be observable; got {updated!r}"
    assert updated["Role"] == role_arn, (
        f"updating only Timeout must not disturb the execution role; got {updated['Role']!r}"
    )
    assert updated["Version"] == "$LATEST", (
        f"updating configuration on an unpublished function must not mint a new version; got "
        f"{updated['Version']!r}"
    )
    assert updated["Runtime"] == "nodejs22.x" and updated["Handler"] == "index.handler", (
        f"updating only Timeout must not disturb the runtime or handler; got "
        f"{updated['Runtime']!r}/{updated['Handler']!r}"
    )
    assert updated["Environment"]["Variables"] == {"BUCKET_NAME": bucket, "TABLE_NAME": table}, (
        f"updating only Timeout must not disturb the environment block; got "
        f"{updated['Environment']!r}"
    )
    assert "DeadLetterConfig" not in updated, (
        f"updating only Timeout must not introduce a DLQ; got {sorted(updated)!r}"
    )


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-rekrole-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
            "rekognition:DetectLabels", "dynamodb:PutItem", "s3:GetObject"]}]}))
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role_policy(RoleName=name,
                                                               PolicyName="inline"))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


def _zipped(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.js", date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _create(ctx, lam, fn: str, role_arn: str, env: dict[str, str]) -> dict:
    """CreateFunction with the bounded retry a fresh role needs.

    A role that IAM just returned is not yet assumable by Lambda, and the create fails
    InvalidParameterValueException("The role defined for the function cannot be assumed by Lambda").
    IAM exposes no condition to poll, so the retry at FIRST USE is what makes this correct; a shell
    loop hides the same wait in `until aws lambda create-function; do sleep 5; done`.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="nodejs22.x", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zipped(_STUB)}, Timeout=60, Environment={"Variables": env},
                Tags={"sim2real": "reference-architectures"})
            ctx.on_cleanup(lambda: _drop_function(ctx, fn))
            return created
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValueException":
                raise
            time.sleep(5)
    raise AssertionError(
        f"Lambda never accepted the freshly created role within {_ROLE_ASSUMABLE_DEADLINE_S}s; "
        f"last error code was {last!r}"
    )


def _drop_function(ctx, fn: str) -> None:
    from botocore.exceptions import ClientError

    try:
        ctx.client("lambda").delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
