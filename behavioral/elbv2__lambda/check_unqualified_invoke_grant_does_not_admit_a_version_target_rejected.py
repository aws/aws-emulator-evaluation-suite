"""unqualified-invoke-grant-does-not-admit-a-version-target-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unqualified-invoke-grant-does-not-admit-a-version-target-rejected"
GROUP = "lambda-target-registration"
SERVICES = ["elbv2", "lambda"]

_ELB = "elasticloadbalancing.amazonaws.com"
_SOURCE = "def handler(event, context):\n    return {'statusCode': 204}\n"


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


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("svc.py", _SOURCE)
    return buf.getvalue()


def _function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying only while the fresh role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="svc.handler",
                Code={"ZipFile": _zip()}, Timeout=5, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _register_granted(elb, tg_arn: str, target: str) -> None:
    """Register ``target``, waiting out AccessDenied only while a new grant propagates."""
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": target}])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _ids(elb, tg_arn: str) -> list[str]:
    return [d["Target"]["Id"] for d in
            elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An invoke grant on the unqualified function lets a target group register the function but
    not its version 1: RegisterTargets is refused for the version until a grant names that qualifier.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    elb = ctx.client("elbv2")

    role = ctx.unique_name("sim2real-xsvc-tgver-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-tgver-")
    _function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    version = lam.publish_version(FunctionName=fn)
    assert version["Version"] == "1", f"the first published version is {version['Version']!r}"
    fn_arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    version_arn = version["FunctionArn"]
    assert version_arn == f"{fn_arn}:1", "the version ARN is not the function ARN qualified by 1"

    groups = {}
    for role_of in ("control", "subject"):
        arn = elb.create_target_group(
            Name=ctx.unique_name(f"sim2real-{role_of[:4]}-")[:32], TargetType="lambda",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["TargetGroups"][0]["TargetGroupArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: elb.delete_target_group(TargetGroupArn=a),
                                 "TargetGroupNotFound"))
        groups[role_of] = arn
        sid = f"elb-{role_of}"
        lam.add_permission(FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
                           Principal=_ELB, SourceArn=arn, SourceAccount=ctx.account)
        ctx.on_cleanup(_teardown(lambda s=sid: lam.remove_permission(FunctionName=fn, StatementId=s),
                                 "ResourceNotFoundException"))
    control, subject = groups["control"], groups["subject"]

    ctx.on_cleanup(_teardown(
        lambda: elb.deregister_targets(TargetGroupArn=control, Targets=[{"Id": fn_arn}]),
        "TargetGroupNotFound", "InvalidTarget"))
    _register_granted(elb, control, fn_arn)
    assert _ids(elb, control) == [fn_arn], "the unqualified grant did not admit the function itself"

    ctx.on_cleanup(_teardown(
        lambda: elb.deregister_targets(TargetGroupArn=subject, Targets=[{"Id": version_arn}]),
        "TargetGroupNotFound", "InvalidTarget"))
    code, message = _refused(lambda: elb.register_targets(TargetGroupArn=subject,
                                                          Targets=[{"Id": version_arn}]))
    assert code == "AccessDenied", f"registering version 1 under the unqualified grant answered {code!r}"
    group_resource = subject.rsplit(":", 1)[1]
    assert message.startswith(
        "elasticloadbalancing principal does not have permission to invoke arn:"
    ) and message.endswith(f":{group_resource}") and (
        f":function:{fn}:1 from target group arn:" in message), (
        f"the refusal of version 1 does not name the denied invoke of that version: {message!r}")
    assert _ids(elb, subject) == [], "the refused version registration left a target behind"

    lam.add_permission(FunctionName=fn, Qualifier="1", StatementId="elb-version",
                       Action="lambda:InvokeFunction", Principal=_ELB, SourceArn=subject,
                       SourceAccount=ctx.account)
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, Qualifier="1", StatementId="elb-version"),
        "ResourceNotFoundException"))
    _register_granted(elb, subject, version_arn)
    assert _ids(elb, subject) == [version_arn], "the version grant did not admit version 1"
    statements = json.loads(lam.get_policy(FunctionName=fn, Qualifier="1")["Policy"])["Statement"]
    assert [(s["Sid"], s["Resource"]) for s in statements] == [("elb-version", version_arn)], (
        f"version 1's policy holds {len(statements)} statement(s), expected only its own grant")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
