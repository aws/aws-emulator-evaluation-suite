"""register-lambda-target-without-invoke-permission-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-lambda-target-without-invoke-permission-rejected"
GROUP = "lambda-target"
SERVICES = ["elbv2", "lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_SRC = '''
def handler(event, context):
    return {"statusCode": 200, "isBase64Encoded": False, "headers": {}, "body": "up"}
'''


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SRC)
    return buf.getvalue()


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
                    budget_s: float = 30.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, waiting out the new role's propagation with a bounded retry."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=3, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new execution role never became assumable by Lambda")


def _register_once_granted(elb, tg_arn: str, target_id: str) -> None:
    """Register, waiting out the resource policy's propagation with a bounded retry."""
    for attempt in range(8):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": target_id}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("registration was still refused after the invoke permission was added")


def _registered_ids(elb, tg_arn: str) -> list:
    descs = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return [d["Target"]["Id"] for d in descs]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTargets refuses a Lambda alias that has not granted Elastic Load Balancing
    lambda:InvokeFunction, registers nothing, and accepts the same call once the grant exists.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    iam, lam, elb, logs = (ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2"),
                           ctx.client("logs"))
    fn = ctx.unique_name("sim2real-xsvc-noperm-")
    tg_name = ctx.unique_name("sim2real-np-")[:32]

    role = ctx.unique_name("sim2real-xsvc-noperm-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    version = lam.publish_version(FunctionName=fn)["Version"]
    alias_arn = lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=version)["AliasArn"]

    tg_arn = elb.create_target_group(
        Name=tg_name, TargetType="lambda", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(_teardown(lambda: elb.delete_target_group(TargetGroupArn=tg_arn),
                             "TargetGroupNotFound"))
    ctx.on_cleanup(_teardown(
        lambda: elb.deregister_targets(TargetGroupArn=tg_arn, Targets=[{"Id": alias_arn}]),
        "TargetGroupNotFound", "InvalidTarget"))

    got = _refusal(lambda: elb.register_targets(TargetGroupArn=tg_arn,
                                                Targets=[{"Id": alias_arn}]))
    want = ("AccessDenied", f"elasticloadbalancing principal does not have permission to invoke "
                            f"{alias_arn} from target group {tg_arn}")
    assert got == want, f"refusal without a grant was {got!r}"
    assert _registered_ids(elb, tg_arn) == [], "a refused registration left a target behind"

    lam.add_permission(FunctionName=fn, Qualifier="live", StatementId="elb-invoke",
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com",
                       SourceArn=tg_arn, SourceAccount=ctx.account)
    _register_once_granted(elb, tg_arn, alias_arn)

    ids = _registered_ids(elb, tg_arn)
    assert ids == [alias_arn], f"after the grant the group holds {len(ids)} target(s): {ids!r}"
    policy = json.loads(lam.get_policy(FunctionName=fn, Qualifier="live")["Policy"])
    principals = [s["Principal"] for s in policy["Statement"]]
    assert principals == [{"Service": "elasticloadbalancing.amazonaws.com"}], (
        f"alias policy principals are {principals!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
