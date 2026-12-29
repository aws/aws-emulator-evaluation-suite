"""role-with-no-policies-is-denied-user-notifications-actions."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-with-no-policies-is-denied-user-notifications-actions"
GROUP = "authorization"
SERVICES = ["iam", "notifications"]

_GRANT_NAME = "sim2real-notif-list-configs"

# A denial may close with a console link and an API pointer that both carry one per-request
# authorization id; that id is the only part of the message taken from the response.
_POINTER = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(\w+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (\w+)\Z"
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _left(ctx, cap_s):
    left = ctx.time_left()
    return max(5.0, min(cap_s, (cap_s if left is None else left) - 20.0))


def _denied_text(message, principal, action, resource):
    """The implicit-deny message for ``principal``, ``action`` and ``resource``, pointer read back."""
    text = (
        f"User: {principal} is not authorized to perform: {action} on resource: {resource} "
        f"because no identity-based policy allows the {action} action"
    )
    tail = _POINTER.search(message)
    if tail and tail.group(1) == tail.group(2):
        text += tail.group(0)
    return text


def _as_role(ctx, sts, role_arn, session_name, op, *, expect_denied):
    """Call notifications ``op`` in a fresh session of ``role_arn``, a new session per attempt.

    A new role's trust, its first session token and a new grant each reach the service only
    after they propagate, and a session taken before a grant lands keeps the earlier answer.
    With ``expect_denied`` this returns the (code, message) of the refusal and raises on success;
    otherwise it returns the response, retrying only the not-yet-propagated refusal.
    """
    deadline = time.monotonic() + _left(ctx, 180.0)
    last = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            client = ctx.client(
                "notifications",
                region="us-east-1",
                creds={
                    "aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"],
                },
            )
            got = getattr(client, op)()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            last = (code, exc.response["Error"].get("Message", ""))
            waiting = {"AccessDenied", "UnrecognizedClientException"}
            if not expect_denied:
                waiting.add("AccessDeniedException")
            if code not in waiting:
                if expect_denied:
                    return last
                raise
            if time.monotonic() > deadline:
                break
        else:
            if expect_denied:
                raise AssertionError(f"{op} was expected to be refused, it returned {got!r}")
            return got
        time.sleep(min(3.0 * (attempt + 1), 20.0))
    raise AssertionError(f"{op} as the role did not settle within 10 attempts; last answer {last!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role with no policies is refused User Notifications calls with the implicit-deny message;
    an inline grant of one action lets exactly that call through while a sibling stays refused."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-xsvc-notif-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    attached = iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]
    inline = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    assert attached == [] and inline == [], f"a new role carried policies: {attached!r} {inline!r}"

    session_name = ctx.unique_name("s-")
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    scope = f"arn:aws:notifications:us-east-1:{ctx.account}"
    for op, action, resource in (
        ("list_notification_configurations", "notifications:ListNotificationConfigurations",
         f"{scope}:configuration/*"),
        ("list_notification_hubs", "notifications:ListNotificationHubs", f"{scope}:*"),
    ):
        code, msg = _as_role(ctx, sts, role_arn, session_name, op, expect_denied=True)
        assert (code, msg) == ("AccessDeniedException", _denied_text(msg, principal, action, resource)), (
            f"{action} by a role with no policies gave {(code, msg)!r}"
        )

    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "notifications:ListNotificationConfigurations",
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=_GRANT_NAME, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_GRANT_NAME), "NoSuchEntity"
    ))
    stored = iam.get_role_policy(RoleName=role_name, PolicyName=_GRANT_NAME)["PolicyDocument"]
    assert stored == grant, f"the stored inline policy was {stored!r}"

    listed = _as_role(
        ctx, sts, role_arn, session_name, "list_notification_configurations", expect_denied=False
    )
    assert isinstance(listed.get("notificationConfigurations"), list), (
        f"the granted call returned no configuration list: {listed!r}"
    )

    code, msg = _as_role(ctx, sts, role_arn, session_name, "list_notification_hubs", expect_denied=True)
    action = "notifications:ListNotificationHubs"
    expected = _denied_text(msg, principal, action, f"{scope}:*")
    assert (code, msg) == ("AccessDeniedException", expected), (
        f"ListNotificationHubs, which the grant does not name, gave {(code, msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
