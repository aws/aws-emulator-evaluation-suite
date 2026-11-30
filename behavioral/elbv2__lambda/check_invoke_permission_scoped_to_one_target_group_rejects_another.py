"""invoke-permission-scoped-to-one-target-group-rejects-another."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-permission-scoped-to-one-target-group-rejects-another"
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


def _grant(lam, fn: str, sid: str, tg_arn: str, account: str) -> None:
    lam.add_permission(FunctionName=fn, Qualifier="live", StatementId=sid,
                       Action="lambda:InvokeFunction",
                       Principal="elasticloadbalancing.amazonaws.com",
                       SourceArn=tg_arn, SourceAccount=account)


def _registered_ids(elb, tg_arn: str) -> list:
    descs = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return [d["Target"]["Id"] for d in descs]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant whose SourceArn names one target group lets only that group register the alias:
    a second group is refused AccessDenied until the alias grants it too.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    iam, lam, elb, logs = (ctx.client("iam"), ctx.client("lambda"), ctx.client("elbv2"),
                           ctx.client("logs"))
    fn = ctx.unique_name("sim2real-xsvc-scoped-")

    role = ctx.unique_name("sim2real-xsvc-scoped-role-")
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

    groups = []
    for label in ("granted", "other"):
        arn = elb.create_target_group(
            Name=ctx.unique_name(f"sim2real-{label}-")[:32], TargetType="lambda",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        ctx.on_cleanup(_teardown(
            lambda a=arn: elb.deregister_targets(TargetGroupArn=a, Targets=[{"Id": alias_arn}]),
            "TargetGroupNotFound", "InvalidTarget"))
        groups.append(arn)
    granted, other = groups

    _grant(lam, fn, "elb-granted", granted, ctx.account)
    _register_once_granted(elb, granted, alias_arn)
    assert _registered_ids(elb, granted) == [alias_arn], "the granted group did not register the alias"

    got = _refusal(lambda: elb.register_targets(TargetGroupArn=other, Targets=[{"Id": alias_arn}]))
    want = ("AccessDenied", f"elasticloadbalancing principal does not have permission to invoke "
                            f"{alias_arn} from target group {other}")
    assert got == want, f"registering into a group the grant does not name gave {got!r}"
    assert _registered_ids(elb, other) == [], "a refused registration left a target behind"

    _grant(lam, fn, "elb-other", other, ctx.account)
    _register_once_granted(elb, other, alias_arn)
    assert _registered_ids(elb, other) == [alias_arn], "the second grant did not admit the alias"
    assert _registered_ids(elb, granted) == [alias_arn], "the first group lost its target"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
