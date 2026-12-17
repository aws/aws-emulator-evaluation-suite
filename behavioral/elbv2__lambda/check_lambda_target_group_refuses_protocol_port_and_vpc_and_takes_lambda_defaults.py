"""lambda-target-group-refuses-protocol-port-and-vpc-and-takes-lambda-defaults."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-group-refuses-protocol-port-and-vpc-and-takes-lambda-defaults"
GROUP = "cross-service"
SERVICES = ["elbv2", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": "elbv2-lambda-create-group"}]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

_HANDLER = '''
def handler(event, context):
    return {"statusCode": 200, "statusDescription": "200 OK", "isBase64Encoded": False,
            "headers": {"Content-Type": "text/plain"}, "body": "ok"}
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A lambda target group refuses a protocol, port or VPC; without them it is created with
    health checks off and lambda's defaults, and lists the registered function as not in use.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    elb = ctx.client("elbv2")
    net = ctx.network()
    fn_name, fn_arn = _function(ctx)
    name = ctx.unique_name("sim2real-xsvc-tg-")

    # Each member is refused on its own; the message names it as the console labels it.
    for extra, label in (({"Protocol": "HTTP"}, "Protocol"), ({"Port": 80}, "Port"),
                         ({"VpcId": net.vpc_id}, "VPC ID")):
        got = _refusal(lambda e=extra: elb.create_target_group(
            Name=name, TargetType="lambda", Tags=_LABEL, **e))
        want = f"{label} cannot be specified for target groups with target type 'lambda'"
        assert got == ("ValidationError", want), (
            f"a lambda target group with {extra!r} was refused as {got!r}, expected {want!r}")
    missing = _refusal(lambda: elb.describe_target_groups(Names=[name]))
    assert missing == ("TargetGroupNotFound", "One or more target groups not found"), (
        f"after the refusals the name {name!r} reads as {missing!r}, expected not found")

    made = elb.create_target_group(Name=name, TargetType="lambda", Tags=_LABEL)["TargetGroups"][0]
    tg_arn = made["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    again = elb.create_target_group(Name=name, TargetType="lambda", Tags=_LABEL)["TargetGroups"][0]
    assert again["TargetGroupArn"] == tg_arn, (
        f"repeating the identical create returned {again['TargetGroupArn']!r}, expected {tg_arn!r}")

    group = elb.describe_target_groups(TargetGroupArns=[tg_arn])["TargetGroups"][0]
    for absent in ("Protocol", "Port", "VpcId"):
        assert absent not in group, f"the lambda group reports {absent}={group[absent]!r}"
    seen = {k: group[k] for k in ("TargetType", "HealthCheckEnabled", "HealthCheckPath",
                                   "HealthCheckIntervalSeconds", "HealthCheckTimeoutSeconds",
                                   "HealthyThresholdCount", "UnhealthyThresholdCount", "Matcher")}
    assert seen == {"TargetType": "lambda", "HealthCheckEnabled": False, "HealthCheckPath": "/",
                    "HealthCheckIntervalSeconds": 35, "HealthCheckTimeoutSeconds": 30,
                    "HealthyThresholdCount": 5, "UnhealthyThresholdCount": 2,
                    "Matcher": {"HttpCode": "200"}}, f"the lambda group's settings are {seen!r}"
    attrs = {a["Key"]: a["Value"] for a in
             elb.describe_target_group_attributes(TargetGroupArn=tg_arn)["Attributes"]}
    assert attrs["lambda.multi_value_headers.enabled"] == "false", (
        f"lambda.multi_value_headers.enabled defaults to {attrs['lambda.multi_value_headers.enabled']!r}")

    _register(ctx, tg_arn, fn_name, fn_arn)
    health = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    got = [(h["Target"]["Id"], h["TargetHealth"]["State"], h["TargetHealth"].get("Reason"))
           for h in health]
    # No listener routes to the group yet, so its one target is registered but not in use.
    assert got == [(fn_arn, "unused", "Target.NotInUse")], (
        f"the registered function reads as {got!r}, expected it listed as unused, not in use")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
