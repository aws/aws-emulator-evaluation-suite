"""role-arn-trusting-another-service-principal-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-arn-trusting-another-service-principal-rejected"
GROUP = "service-role"
SERVICES = ["cloudcontrol", "cloudformation", "logs"]

GROUP_TYPE = "AWS::Logs::LogGroup"
CFN_PRINCIPAL = "cloudformation.amazonaws.com"
OTHER_PRINCIPAL = "hooks.cloudformation.amazonaws.com"
_REQUEST_WAIT_S = 180.0
_ACCEPT_ATTEMPTS = 10
_DENIED_PREFIX = "Unable to assume role "
_DENIED_SUFFIX = (
    ": the role is either invalid or does not grant CloudFormation permission to assume it"
)
_TERMINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _trust(principal):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": principal},
            "Action": "sts:AssumeRole",
        }],
    })


def _handler_actions(cfn):
    """The IAM actions the log group schema's create, read and delete handlers declare."""
    schema = json.loads(cfn.describe_type(Type="RESOURCE", TypeName=GROUP_TYPE)["Schema"])
    return sorted({
        action
        for handler in ("create", "read", "delete")
        for action in schema["handlers"][handler]["permissions"]
    })


def _make_role(ctx, iam, principal, actions):
    name = ctx.unique_name("sim2real-xsvc-ccrole-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=_trust(principal),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="handler-permissions",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
        }),
    )
    return name, arn


def _drop_role(iam, name):
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="handler-permissions")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_group(logs, group):
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _terminal(cc, token):
    stop = time.monotonic() + _REQUEST_WAIT_S
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _TERMINAL:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request not terminal after {_REQUEST_WAIT_S}s: {event!r}")
        time.sleep(2.0)


def _create_group(cc, group, role_arn):
    return cc.create_resource(
        TypeName=GROUP_TYPE,
        DesiredState=json.dumps({"LogGroupName": group}),
        RoleArn=role_arn,
        ClientToken=str(uuid.uuid4()),
    )["ProgressEvent"]


def _create_once_trusted(cc, group, role_arn):
    """Create the group under ``role_arn``, retrying while a new trust policy propagates."""
    last = None
    for attempt in range(_ACCEPT_ATTEMPTS):
        try:
            event = _terminal(cc, _create_group(cc, group, role_arn)["RequestToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            last = exc.response["Error"]
        else:
            if event["OperationStatus"] == "SUCCESS":
                return event
            last = event
        # IAM trust changes expose no readiness signal; back off before the next attempt.
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"the role was never usable for CreateResource: {last!r}")


def _group_names(logs, group):
    return [
        g["logGroupName"]
        for g in logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups", [])
    ]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Cloud Control RoleArn is assumed by cloudformation.amazonaws.com: a role trusting only
    another service principal is refused and creates nothing until its trust names CloudFormation.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    actions = _handler_actions(cfn)
    assert "logs:CreateLogGroup" in actions, (
        f"the {GROUP_TYPE} handlers declare {actions!r}, without logs:CreateLogGroup"
    )
    # The untrusted role is created first, so it is older than the role the barrier proves.
    wrong_name, wrong_arn = _make_role(ctx, iam, OTHER_PRINCIPAL, actions)
    _, right_arn = _make_role(ctx, iam, CFN_PRINCIPAL, actions)

    control_group = ctx.unique_name("sim2real-xsvc-ccrole-ok-")
    ctx.on_cleanup(lambda: _drop_group(logs, control_group))
    _create_once_trusted(cc, control_group, right_arn)
    assert _group_names(logs, control_group) == [control_group], (
        f"CloudWatch Logs lists {_group_names(logs, control_group)!r} after the trusted create"
    )

    refused_group = ctx.unique_name("sim2real-xsvc-ccrole-no-")
    ctx.on_cleanup(lambda: _drop_group(logs, refused_group))
    try:
        accepted = _create_group(cc, refused_group, wrong_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"a role trusting only {OTHER_PRINCIPAL} was accepted: {accepted!r}")
    code, message = got
    assert code == "AccessDeniedException", (
        f"CreateResource with a role trusting only {OTHER_PRINCIPAL} answered {code!r}"
    )
    # The role ARN sits between these two fixed parts and is left out of the comparison.
    assert message.startswith(_DENIED_PREFIX) and message.endswith(_DENIED_SUFFIX), (
        f"the refusal message does not read '{_DENIED_PREFIX}<role ARN>{_DENIED_SUFFIX}'"
    )
    assert _group_names(logs, refused_group) == [], (
        f"the refused request still created {_group_names(logs, refused_group)!r}"
    )

    iam.update_assume_role_policy(RoleName=wrong_name, PolicyDocument=_trust(CFN_PRINCIPAL))
    _create_once_trusted(cc, refused_group, wrong_arn)
    assert _group_names(logs, refused_group) == [refused_group], (
        f"CloudWatch Logs lists {_group_names(logs, refused_group)!r} once the role trusts "
        f"{CFN_PRINCIPAL}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
