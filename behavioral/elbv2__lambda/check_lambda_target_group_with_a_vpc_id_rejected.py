"""lambda-target-group-with-a-vpc-id-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-target-group-with-a-vpc-id-rejected"
GROUP = "lambda-target"
SERVICES = ["elbv2", "lambda"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = '''
def handler(event, context):
    return {"statusCode": 200, "isBase64Encoded": False, "body": "ok"}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _not_found(elb, name: str) -> tuple[str, str]:
    """The (code, message) DescribeTargetGroups answers for ``name``; finding it fails the check."""
    try:
        found = elb.describe_target_groups(Names=[name])["TargetGroups"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a target group named as requested exists: {len(found)} match(es)")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """CreateTargetGroup with TargetType lambda refuses a VpcId with ValidationError and creates
    nothing, while the same request without it makes a group that accepts the function as its
    target.
    """
    iam, lam, elb, logs = (ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2"),
                           ctx.client("logs"))
    fn = ctx.unique_name("sim2real-xsvc-tgvpc-fn-")
    role = ctx.unique_name("sim2real-xsvc-tgvpc-role-")
    tg_name = ctx.unique_name("sim2real-tgvpc-")[:32]
    vpc_id = ctx.network().vpc_id

    try:
        made = elb.create_target_group(Name=tg_name, TargetType="lambda", VpcId=vpc_id,
                                       Tags=_TAG)["TargetGroups"][0]["TargetGroupArn"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=made),
                                 "TargetGroupNotFound"))
        raise AssertionError("a lambda target group naming a VPC was created")
    assert got == ("ValidationError",
                   "VPC ID cannot be specified for target groups with target type 'lambda'"), (
        f"a lambda target group with a VpcId answered {got!r}")
    missing = _not_found(elb, tg_name)
    assert missing == ("TargetGroupNotFound", "One or more target groups not found"), (
        f"after the refusal, looking the name up answered {missing!r}")

    role_arn = iam.create_role(
        RoleName=role, Tags=_TAG,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY),
                             "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip()}, Timeout=10, Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The legal neighbour: the identical request without the VPC.
    tg_arn = elb.create_target_group(Name=tg_name, TargetType="lambda",
                                     Tags=_TAG)["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    listed = elb.describe_target_groups(Names=[tg_name])["TargetGroups"]
    assert [g["TargetGroupArn"] for g in listed] == [tg_arn], "the created group does not list by name"
    assert "VpcId" not in listed[0], "the lambda target group reports a VPC"

    lam.add_permission(FunctionName=fn, StatementId="elb", Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn)
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    targets = [d["Target"]["Id"] for d in
               elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]]
    assert targets == [fn_arn], f"the group holds {len(targets)} target(s), expected the function"

    elb.delete_target_group(TargetGroupArn=tg_arn)
    gone = _not_found(elb, tg_name)
    assert gone == ("TargetGroupNotFound", "One or more target groups not found"), (
        f"the deleted group answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
