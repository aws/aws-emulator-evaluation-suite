"""cron-hour-step-from-midnight-places-next-rotation-on-the-eight-hour-grid."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cron-hour-step-from-midnight-places-next-rotation-on-the-eight-hour-grid'
GROUP = 'rotation'
SERVICES = ['secretsmanager']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _secret(ctx, sm, name, **kwargs):
    """Create a secret and register its force-delete."""
    resp = sm.create_secret(Name=name, **kwargs)
    ctx.on_cleanup(_teardown(
        lambda arn=resp["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    return resp


_ROTATION_SOURCE = """
import json
import boto3


def handler(event, context):
    print("ROTATION_EVENT " + json.dumps(event, sort_keys=True))
    client = boto3.client("secretsmanager")
    arn, token, step = event["SecretId"], event["ClientRequestToken"], event["Step"]
    if step == "createSecret":
        try:
            client.get_secret_value(SecretId=arn, VersionId=token, VersionStage="AWSPENDING")
        except client.exceptions.ResourceNotFoundException:
            client.put_secret_value(SecretId=arn, ClientRequestToken=token,
                                    SecretString="rotated-value", VersionStages=["AWSPENDING"])
    elif step == "finishSecret":
        meta = client.describe_secret(SecretId=arn)
        current = next(v for v, s in meta["VersionIdsToStages"].items() if "AWSCURRENT" in s)
        if current != token:
            client.update_secret_version_stage(SecretId=arn, VersionStage="AWSCURRENT",
                                               MoveToVersionId=token, RemoveFromVersionId=current)
"""


def _zip_bytes(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("lambda_function.py", code)
    return buf.getvalue()


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _rotation_function(ctx) -> tuple[str, str]:
    """A rotation function Secrets Manager may invoke; returns (name, arn)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-behav-rotrole-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="rotate", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Resource": f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:sim2real-behav-*",
             "Action": [
                "secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue",
                "secretsmanager:PutSecretValue", "secretsmanager:UpdateSecretVersionStage"]},
            {"Effect": "Allow", "Resource": "*", "Action": [
                "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="rotate"),
                             "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-behav-rotfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    deadline = time.monotonic() + 90
    while True:
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn,
                Handler="lambda_function.handler", Code={"ZipFile": _zip_bytes(_ROTATION_SOURCE)},
                Timeout=30,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                time.monotonic() > deadline
            ):
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    lam.add_permission(FunctionName=fn, StatementId="secretsmanager", Action="lambda:InvokeFunction",
                       Principal="secretsmanager.amazonaws.com", SourceAccount=ctx.account)
    return fn, fn_arn


def _cancel_rotation(sm, arn):
    """Turn rotation off before the secret is reaped (LIFO: registered after the secret)."""
    return _teardown(lambda: sm.cancel_rotate_secret(SecretId=arn), "ResourceNotFoundException")


_SCHEDULE = "cron(0 /8 ? * SAT *)"


def _window_floor(at):
    """The earliest NextRotationDate a call at ``at`` allows: the start of the Saturday 00:00, 08:00
    or 16:00 UTC one-hour window ``at`` falls inside, else ``at`` itself."""
    if at.weekday() == 5 and at.hour in (0, 8, 16):
        return at.replace(minute=0, second=0, microsecond=0)
    return at


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """cron(0 /8 ? * SAT *) rotates every eight hours from midnight on Saturdays, so NextRotationDate
    lies in a one-hour window opening at 00:00, 08:00 or 16:00 UTC on the next Saturday slot.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotate-secrets_schedule.html
    """
    sm = ctx.client("secretsmanager")
    _fn, fn_arn = _rotation_function(ctx)
    secret = _secret(ctx, sm, ctx.unique_name("sim2real-behav-cron8-"), SecretString="v")
    ctx.on_cleanup(_cancel_rotation(sm, secret["ARN"]))

    called_at = datetime.datetime.now(datetime.timezone.utc)
    sm.rotate_secret(SecretId=secret["ARN"], RotationLambdaARN=fn_arn, RotateImmediately=False,
                     RotationRules={"ScheduleExpression": _SCHEDULE})
    desc = sm.describe_secret(SecretId=secret["ARN"])
    assert desc.get("RotationRules", {}).get("ScheduleExpression") == _SCHEDULE, (
        f"the schedule must round-trip, got {desc.get('RotationRules')!r}"
    )
    nxt = desc.get("NextRotationDate")
    assert nxt is not None, f"an enabled schedule must report NextRotationDate, keys {sorted(desc)!r}"
    nxt = nxt.astimezone(datetime.timezone.utc)
    assert nxt.weekday() == 5, f"NextRotationDate must fall on a Saturday, got {nxt.isoformat()}"
    window_start = nxt.replace(minute=0, second=0, microsecond=0)
    assert window_start.hour in (0, 8, 16), (
        f"NextRotationDate {nxt.isoformat()} is not in a window starting at 00:00, 08:00 or 16:00"
    )
    assert nxt <= window_start + datetime.timedelta(hours=1), (
        f"NextRotationDate {nxt.isoformat()} falls outside its one-hour window"
    )
    assert _window_floor(called_at) <= nxt <= called_at + datetime.timedelta(days=7, hours=9), (
        f"NextRotationDate {nxt.isoformat()} is not the next Saturday 8-hour slot after "
        f"{called_at.isoformat()}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
