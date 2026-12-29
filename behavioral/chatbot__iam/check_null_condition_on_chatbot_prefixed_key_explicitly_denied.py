"""null-condition-on-chatbot-prefixed-key-explicitly-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "null-condition-on-chatbot-prefixed-key-explicitly-denied"
GROUP = "condition-keys"
SERVICES = ["chatbot", "iam"]

_POLICY = "absent-key-guard"
_TAG_KEY = "sim2real-owner"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _guard(condition_key: str) -> str:
    """Allow GetCustomAction, but deny it whenever ``condition_key`` is missing from the request."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "chatbot:GetCustomAction", "Resource": "*"},
        {
            "Effect": "Deny",
            "Action": "chatbot:GetCustomAction",
            "Resource": "*",
            "Condition": {"Null": {condition_key: "true"}},
        },
    ]})


def _read_once_allowed(client, arn: str) -> dict:
    """GetCustomAction, retried while the latest policy version has not reached authorization."""
    delay = 1.0
    for attempt in range(10):
        try:
            return client.get_custom_action(CustomActionArn=arn)["CustomAction"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 8.0)
    raise AssertionError("unreachable")


def _refusal_once_effective(client, arn: str) -> tuple[str, str]:
    """The (code, message) GetCustomAction is refused with, read once the new policy applies."""
    delay = 1.0
    for attempt in range(10):
        try:
            result = client.get_custom_action(CustomActionArn=arn)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        if attempt == 9:
            raise AssertionError(f"GetCustomAction stayed allowed under the deny: {result!r}")
        time.sleep(delay)
        delay = min(delay * 1.6, 8.0)
    raise AssertionError("unreachable")


def _session(ctx, role_arn: str, session_name: str):
    """A chatbot client for an assumed session of ``role_arn``, and the session's ARN."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)
            break
        except ClientError as exc:
            # A just-created role can be refused for a few seconds while IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 8.0)
    creds = got["Credentials"]
    client = ctx.client("chatbot", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client, got["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Chatbot puts no service-specific key in the request context: a Deny guarded by Null on a
    chatbot: key always applies, while the same guard on the action's own aws:ResourceTag does not.

    Reference: https://docs.aws.amazon.com/chatbot/latest/adminguide/security-iam.html
    """
    chatbot = ctx.client("chatbot")
    iam = ctx.client("iam")

    action_name = ctx.unique_name("sim2real-xsvc-nk").replace("-", "")[:64]
    action_arn = chatbot.create_custom_action(
        ActionName=action_name,
        Definition={"CommandText": "cloudwatch describe-alarms"},
        Tags=[{"TagKey": _TAG_KEY, "TagValue": "present"}, {"TagKey": "sim2real", "TagValue": CHECK}],
    )["CustomActionArn"]
    ctx.on_cleanup(_teardown(lambda: chatbot.delete_custom_action(CustomActionArn=action_arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:chatbot::{ctx.account}:custom-action/{action_name}",
                        action_arn), f"CreateCustomAction answered an unexpected ARN: {action_arn!r}"

    role_name = ctx.unique_name("sim2real-xsvc-cbnull-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_guard(f"aws:ResourceTag/{_TAG_KEY}"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
                             "NoSuchEntity"))

    session_name = ctx.unique_name("cbnull")[:64]
    scoped, session_arn = _session(ctx, role_arn, session_name)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}", (
        f"AssumeRole named an unexpected session ARN: {session_arn!r}"
    )

    control = _read_once_allowed(scoped, action_arn)
    assert control["CustomActionArn"] == action_arn, (
        f"with the tag key present the read returned {control.get('CustomActionArn')!r}"
    )

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_guard("chatbot:ActionName"))
    code, message = _refusal_once_effective(scoped, action_arn)
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: chatbot:GetCustomAction on resource: "
        f"{action_arn} with an explicit deny in an identity-based policy",
    ), f"the Null guard on a chatbot: key gave {(code, message)!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_guard(f"aws:ResourceTag/{_TAG_KEY}"))
    again = _read_once_allowed(scoped, action_arn)
    assert again["CustomActionArn"] == action_arn, (
        f"after restoring the tag-key guard the read returned {again.get('CustomActionArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
