"""lambda-target-grant-to-another-service-principal-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-grant-to-another-service-principal-rejected"
GROUP = "target-registration"
SERVICES = ["elbv2", "lambda"]

_HANDLER = "def handler(event, context):\n    return {'statusCode': 204}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_TAGS = [{"Key": "sim2real", "Value": "lambda-grant-principal"}]
_FN_ARN = re.compile(r"arn:aws[\w-]*:lambda:[a-z0-9-]+:\d{12}:function:[\w-]+")
_TG_ARN = re.compile(r"arn:aws[\w-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:targetgroup/[\w-]+/[0-9a-f]{16}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _reap_log_group(ctx, logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = _deadline(ctx, 120.0)
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing")
            time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _new_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _package()},
                Tags={"sim2real": "lambda-grant-principal"},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)  # IAM propagation of the new role
            delay = min(delay * 1.6, 10.0)
    raise AssertionError("unreachable")


def _until_active(ctx, lam, name: str) -> None:
    deadline = _deadline(ctx, 120.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r}, expected Active"
        assert time.monotonic() < deadline, "function did not become Active"
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTargets refuses a function whose only invoke grant names another service principal;
    nothing is registered, and the same call succeeds once Elastic Load Balancing is granted.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-lgp-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=_TAGS
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-lgp-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx, logs, f"/aws/lambda/{fn}"))
    fn_arn = _new_function(lam, fn, role_arn)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"arn:aws[\w-]*:lambda:{ctx.region}:\d{{12}}:function:{fn}", fn_arn), (
        f"function ARN has an unexpected shape: {fn_arn!r}"
    )
    _until_active(ctx, lam, fn)

    tg_name = ctx.unique_name("sim2real-lgp-")
    tg_arn = elb.create_target_group(Name=tg_name, TargetType="lambda", Tags=_TAGS)[
        "TargetGroups"
    ][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn), "TargetGroupNotFound"))
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:targetgroup/{tg_name}/[0-9a-f]{{16}}",
        tg_arn,
    ), f"target group ARN has an unexpected shape: {tg_arn!r}"

    # The one break: the grant names API Gateway, scoped to this target group, not ELB.
    lam.add_permission(
        FunctionName=fn, StatementId="other-principal", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com", SourceArn=tg_arn,
    )
    got = _refusal(lambda: elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}]))
    # Graded by template: the function and target group ARNs the message echoes are masked.
    masked = (got[0], _TG_ARN.sub("<target-group-arn>", _FN_ARN.sub("<function-arn>", got[1])))
    assert masked == (
        "AccessDenied",
        "elasticloadbalancing principal does not have permission to invoke <function-arn> "
        "from target group <target-group-arn>",
    ), f"registering under another principal's grant gave {got!r}"

    listed = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    assert listed == [], f"the refused registration left targets behind: {listed!r}"

    # Restore: grant Elastic Load Balancing itself; the identical call now succeeds.
    lam.add_permission(
        FunctionName=fn, StatementId="elb-principal", Action="lambda:InvokeFunction",
        Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn,
    )
    delay = 2.0
    for attempt in range(8):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(delay)  # the new resource-policy statement propagating
            delay = min(delay * 1.6, 10.0)
    listed = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    assert [d["Target"]["Id"] for d in listed] == [fn_arn], (
        f"after the grant the group lists {[d['Target'].get('Id') for d in listed]!r}, not the function"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
