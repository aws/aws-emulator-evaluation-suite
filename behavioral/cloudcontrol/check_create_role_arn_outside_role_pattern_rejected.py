"""create-role-arn-outside-role-pattern-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-role-arn-outside-role-pattern-rejected'
GROUP = 'validation'
SERVICES = ['cloudcontrol']

_ROLE_PATTERN = "arn:.+:iam::[0-9]{12}:role/.+"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _settle(ctx, cc, token: str) -> dict:
    """Poll a resource request until it leaves PENDING and IN_PROGRESS."""
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {cap:.0f}s")
        time.sleep(2)


def _role_not_yet_assumable(code: str, message: str) -> bool:
    """A freshly created role that CloudFormation cannot assume yet (IAM propagation)."""
    text = message.lower()
    if code == "GeneralServiceException":
        return "security token included in the request is invalid" in text
    return code in ("AccessDeniedException", "AccessDenied", "InvalidCredentials") and (
        "assume" in text or "security token" in text
    )


def _create_with_role(ctx, cc, desired: str, role_arn: str) -> dict:
    """CreateResource with ``role_arn``, retried a bounded number of times while IAM propagates."""
    delay = 2.0
    for attempt in range(8):
        try:
            started = cc.create_resource(
                TypeName="AWS::Logs::LogGroup", DesiredState=desired, RoleArn=role_arn,
                ClientToken=str(uuid.uuid4()),
            )["ProgressEvent"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt < 7 and _role_not_yet_assumable(err["Code"], err.get("Message", "")):
                time.sleep(delay)
                delay = min(delay * 2, 20.0)
                continue
            raise
        event = _settle(ctx, cc, started["RequestToken"])
        if event["OperationStatus"] == "SUCCESS":
            return event
        if attempt < 7 and _role_not_yet_assumable(
            event.get("ErrorCode", ""), event.get("StatusMessage", "")
        ):
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
            continue
        raise AssertionError(
            f"create with the role ended {event['OperationStatus']!r}: ErrorCode "
            f"{event.get('ErrorCode')!r}, StatusMessage {event.get('StatusMessage')!r}"
        )
    raise AssertionError("the role never became usable for CreateResource")


def _log_groups_named(logs, name: str) -> list:
    groups = []
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        groups.extend(g for g in page["logGroups"] if g["logGroupName"] == name)
    return groups


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResource refuses a RoleArn naming an IAM user instead of a role with ValidationException,
    creating nothing, while the same request with the role's own ARN creates the log group.
    """
    iam = ctx.client("iam")
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    role_name = ctx.unique_name("sim2real-behav-ccrole-")
    group = ctx.unique_name("sim2real-behav-ccrole-lg-")
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="log-group-handler",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
                {"Effect": "Allow",
                 "Action": ["logs:CreateLogGroup", "logs:PutRetentionPolicy",
                            "logs:DeleteLogGroup"],
                 "Resource": [group_arn, f"{group_arn}:*"]},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="log-group-handler"),
        "NoSuchEntity",
    ))
    assert role_arn.endswith(f":role/{role_name}"), f"IAM returned role ARN {role_arn!r}"

    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"
    ))
    desired = json.dumps({"LogGroupName": group, "RetentionInDays": 1})

    # The same ARN with its resource type changed from role/ to user/ breaks only the pattern.
    user_arn = role_arn.replace(f":role/{role_name}", f":user/{role_name}")
    code, message = _refusal(lambda: cc.create_resource(
        TypeName="AWS::Logs::LogGroup", DesiredState=desired, RoleArn=user_arn,
        ClientToken=str(uuid.uuid4()),
    ))
    assert code == "ValidationException", f"a user ARN as RoleArn gave {code!r}: {message!r}"
    expected = (
        f"1 validation error detected: Value '{user_arn}' at 'roleArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_ROLE_PATTERN}"
    )
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"
    found = _log_groups_named(logs, group)
    assert found == [], f"the refused create still made log group(s) {found!r}"

    event = _create_with_role(ctx, cc, desired, role_arn)
    assert event["Identifier"] == group, (
        f"the accepted create reports identifier {event['Identifier']!r}, expected {group!r}"
    )
    found = _log_groups_named(logs, group)
    assert len(found) == 1, f"DescribeLogGroups under the name returned {found!r}"
    assert found[0].get("retentionInDays") == 1, (
        f"the created log group has retention {found[0].get('retentionInDays')!r}, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
