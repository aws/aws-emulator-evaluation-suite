"""function-arn-registers-only-in-a-lambda-target-group-rejected-in-an-ip-group."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-arn-registers-only-in-a-lambda-target-group-rejected-in-an-ip-group"
GROUP = "cross-service"
SERVICES = ["elbv2", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": "elbv2-lambda-register-kind"}]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_HANDLER = '''
def handler(event, context):
    return {"statusCode": 204, "statusDescription": "204 No Content", "isBase64Encoded": False,
            "headers": {}}
'''


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return _run


def _until(ctx, read, done, what, budget_s=300.0, pause_s=2.0):
    """Re-read until ``done(value)``; raises naming ``what`` and the last value when time is up."""
    left = ctx.time_left()
    end = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 30)))
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still not reached; last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _reap_log_group(logs, name, reads=3, budget_s=120.0):
    """Delete the function's log group until several reads in a row find it gone."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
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
        if clean < reads:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(2)


def _function(ctx):
    """A python function behind a role with no permissions: it needs none to answer."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-xsvc-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _HANDLER)

    def _create():
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
                Tags={t["Key"]: t["Value"] for t in _LABEL})
        except ClientError as exc:
            # A just-created role is not assumable by Lambda until it propagates.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    made = _until(ctx, _create, lambda r: r is not None, "the new role becoming usable",
                  budget_s=120, pause_s=5)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", f"function {name} becoming Active")
    return name, made["FunctionArn"]


def _register(ctx, tg_arn, fn_name, fn_arn):
    elb, lam = ctx.client("elbv2"), ctx.client("lambda")
    lam.add_permission(FunctionName=fn_name, StatementId="alb-invoke",
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn)
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            return
        except ClientError as exc:
            # The invoke grant is checked at registration and takes a moment to propagate.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 15))


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises naming what came back."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _group(ctx, **settings):
    elb = ctx.client("elbv2")
    arn = elb.create_target_group(Name=ctx.unique_name("sim2real-xsvc-tg-"), Tags=_LABEL,
                                  **settings)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=arn),
                             "TargetGroupNotFound"))
    return arn


def _targets(elb, tg_arn):
    return [h["Target"]["Id"] for h in
            elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A function ARN is a valid target Id only in a lambda target group: an ip group refuses it and
    lists no target, while a lambda group registers it, lists it and drops it on deregistration.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    fn_name, fn_arn = _function(ctx)
    ip_arn = _group(ctx, TargetType="ip", Protocol="HTTP", Port=80, VpcId=net.vpc_id)
    fn_group = _group(ctx, TargetType="lambda")

    # Control: the lambda group takes the function and lists it under its ARN.
    _register(ctx, fn_group, fn_name, fn_arn)
    assert _targets(elb, fn_group) == [fn_arn], (
        f"the lambda group lists {_targets(elb, fn_group)!r}, expected only the function")

    got = _refusal(lambda: elb.register_targets(TargetGroupArn=ip_arn, Targets=[{"Id": fn_arn}]))
    assert got == ("ValidationError", f"The IP address '{fn_arn}' is not a valid IPv4 address"), (
        f"registering the function ARN in an ip group was refused as {got!r}")
    assert _targets(elb, ip_arn) == [], (
        f"the ip group lists {_targets(elb, ip_arn)!r} after the refusal, expected no target")

    elb.deregister_targets(TargetGroupArn=fn_group, Targets=[{"Id": fn_arn}])
    left = _until(ctx, lambda: _targets(elb, fn_group), lambda t: t == [],
                  "the deregistered function leaving the lambda group", budget_s=120)
    assert left == [], f"the lambda group still lists {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
