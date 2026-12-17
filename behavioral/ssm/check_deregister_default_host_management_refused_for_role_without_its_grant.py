"""deregister-default-host-management-refused-for-role-without-its-grant."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregister-default-host-management-refused-for-role-without-its-grant"
GROUP = "error-semantics"
SERVICES = ["ssm"]

_SETTING_ID = "/ssm/managed-instance/default-ec2-instance-management-role"
_ACTION = "ssm:DeregisterDefaultHostManagementConfiguration"
_ROLE_ARN = re.compile(r"^arn:(aws[a-z-]*):iam::(\d{12}):role/[\w+=,.@/-]+$")
_ANY_ARN = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:\S+")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_granted(ctx, fn, what: str):
    """Call ``fn`` until a new role's grant is in effect; IAM exposes no readiness signal."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 60.0))
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException") or attempt == 9:
                raise
            if time.monotonic() + delay > deadline:
                raise AssertionError(f"{what} still refused {code!r} when the wait ran out") from exc
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} never admitted")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed only to read the host-management setting is admitted for that read and
    refused AccessDeniedException naming the deregister action and the caller's session.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    account = sts.get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account has shape {len(account)} chars"

    role_name = ctx.unique_name()
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="role that may only read one service setting",
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    shape = _ROLE_ARN.fullmatch(role["Arn"])
    assert shape and shape.group(2) == account, (
        f"CreateRole returned an Arn of unexpected shape ({len(role['Arn'])} chars)"
    )
    partition = shape.group(1)

    setting_arn = f"arn:{partition}:ssm:{ctx.region}:{account}:servicesetting{_SETTING_ID}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:GetServiceSetting", "Resource": setting_arn}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="read-setting", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-setting"), "NoSuchEntity"
    ))

    before = ssm.get_service_setting(SettingId=_SETTING_ID)["ServiceSetting"]
    assert before["SettingId"] == _SETTING_ID, f"read setting {before['SettingId']!r}"

    session = ctx.unique_name()
    creds = _until_granted(
        ctx, lambda: sts.assume_role(RoleArn=role["Arn"], RoleSessionName=session)["Credentials"],
        "AssumeRole",
    )
    limited = ctx.client("ssm", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control: the same session is admitted for the read its policy allows.
    granted = _until_granted(
        ctx, lambda: limited.get_service_setting(SettingId=_SETTING_ID)["ServiceSetting"],
        "GetServiceSetting under the role",
    )
    assert granted["SettingValue"] == before["SettingValue"], (
        f"the role read SettingValue {granted['SettingValue']!r}, the caller {before['SettingValue']!r}"
    )

    caller = f"arn:{partition}:sts::{account}:assumed-role/{role_name}/{session}"
    code, message = _refusal(lambda: limited.deregister_default_host_management_configuration())
    named = _ANY_ARN.findall(message)
    assert named and named[0] == caller, (
        f"the refusal names {len(named)} ARNs and its first is not the assumed-role session"
    )
    got = (code, _ANY_ARN.sub("<arn>", message))
    assert got == (
        "AccessDeniedException",
        f"User: <arn> is not authorized to perform: {_ACTION} on resource: <arn> "
        f"because no identity-based policy allows the {_ACTION} action",
    ), f"deregister under the role answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
