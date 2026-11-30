"""put-test-sources-rejects-success-alarm-the-invoker-role-cannot-read."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-test-sources-rejects-success-alarm-the-invoker-role-cannot-read"
GROUP = "test-sources"
SERVICES = ["resiliencehubv2"]

_TRUST_RH = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "resiliencehub.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LABEL = [{"Key": "sim2real", "Value": "rhv2-source-permissions"}]
_GRANT = "read-alarms"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _missing(action: str) -> str:
    return (
        f"The service IAM role is missing the {action} permission, required for success-criteria "
        f"evaluation. Add {action} to that role, then retry."
    )


def _grant(iam, role: str, actions: list) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=_GRANT, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    }))


def _until_not(fn, *stale: str):
    """Call ``fn`` until it stops answering any ``stale`` message: IAM applies a role policy
    change eventually, and a read during propagation may still see any earlier version.
    """
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"].get("Message") not in stale or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _gone(ctx, rh, arn: str) -> None:
    rh.delete_service(serviceArn=arn)
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(0.0, min(60.0, left - 30.0)))
    while time.monotonic() < deadline:
        try:
            rh.get_service(serviceArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the deleted service still reads back")


def _metric_alarm(ctx, cw) -> str:
    name = ctx.unique_name("sim2real-behav-rhv2-perm-")
    cw.put_metric_alarm(
        AlarmName=name, Namespace="Sim2Real/SourcePermissions", MetricName="Signal",
        Statistic="Maximum", Period=60, EvaluationPeriods=1, Threshold=0.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False, Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: cw.delete_alarms(AlarmNames=[name]))
    arn = cw.describe_alarms(AlarmNames=[name])["MetricAlarms"][0]["AlarmArn"]
    assert arn == f"arn:aws:cloudwatch:{ctx.region}:{ctx.account}:alarm:{name}", (
        "the alarm ARN does not name this account, Region and alarm"
    )
    return arn


def _listed(rh, arn: str, test_id: str) -> set:
    found, token = set(), None
    while True:
        extra = {"nextToken": token} if token else {}
        page = rh.list_test_sources(serviceArn=arn, testId=test_id, **extra)
        found |= {(k, v["alarmArn"]) for item in page["testSources"] for k, v in item.items()}
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A success-criteria alarm source is refused while the invoker role lacks DescribeAlarms, then
    DescribeAlarmHistory, and nothing is stored; with both granted the same source is accepted.
    """
    rh, iam, cw = ctx.client("resiliencehubv2"), ctx.client("iam"), ctx.client("cloudwatch")
    alarm = _metric_alarm(ctx, cw)

    role = ctx.unique_name("sim2real-behav-rhv2-perm-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST_RH, Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_GRANT),
                             "NoSuchEntity"))

    unassumable = (
        f"Cannot assume invoker role '{role}'. Ensure the role exists and its trust policy "
        "allows access."
    )
    svc_name = ctx.unique_name("sim2real-behav-rhv2-perm-")
    svc = _until_not(lambda: rh.create_service(
        name=svc_name, regions=[ctx.region], permissionModel={"invokerRoleName": role},
    ), unassumable)["service"]["serviceArn"]
    ctx.on_cleanup(_teardown(lambda: _gone(ctx, rh, svc), "ResourceNotFoundException"))
    svc_shape = rf"arn:aws:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:service/{re.escape(svc_name)}:[a-z0-9]{{6}}"
    assert re.fullmatch(svc_shape, svc), "the service ARN is not service/<name>:<id> in this account"

    template = f"arn:aws:resiliencehub:{ctx.region}:aws:test-template/aws-dependency-validation:rtdep001"
    test_id = rh.create_test(
        serviceArn=svc, testTemplateArn=template, parameters={"region": [ctx.region]}
    )["test"]["testId"]
    ctx.on_cleanup(_teardown(lambda: rh.delete_test(serviceArn=svc, testId=test_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", test_id), (
        "the test id is not a lowercase UUID"
    )

    source = [{"successCriteriaAlarm": {"alarmArn": alarm}}]

    def put():
        return rh.put_test_sources(serviceArn=svc, testId=test_id, testSources=source)

    code, message = _refusal(put)
    assert code == "ValidationException", f"a role with no CloudWatch permission answered {code!r}"
    assert message == _missing("cloudwatch:DescribeAlarms"), (
        f"a role with no CloudWatch permission: {message!r}"
    )
    assert _listed(rh, svc, test_id) == set(), "a refused source must not be stored"

    _grant(iam, role, ["cloudwatch:DescribeAlarms"])
    try:
        _until_not(put, _missing("cloudwatch:DescribeAlarms"))
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    else:
        raise AssertionError("accepted with DescribeAlarms alone; DescribeAlarmHistory was not required")
    assert code == "ValidationException", f"a role with DescribeAlarms only answered {code!r}"
    assert message == _missing("cloudwatch:DescribeAlarmHistory"), (
        f"a role with DescribeAlarms only: {message!r}"
    )
    assert _listed(rh, svc, test_id) == set(), "a source refused for the second permission was stored"

    _grant(iam, role, ["cloudwatch:DescribeAlarms", "cloudwatch:DescribeAlarmHistory"])
    _until_not(put, _missing("cloudwatch:DescribeAlarms"), _missing("cloudwatch:DescribeAlarmHistory"))
    stored = _listed(rh, svc, test_id)
    assert stored == {("successCriteriaAlarm", alarm)}, f"after both grants the test lists {sorted(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
