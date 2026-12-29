"""explicit-deny-overrides-wildcard-allow-on-notification-hubs-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-deny-overrides-wildcard-allow-on-notification-hubs-denied"
GROUP = "authorization"
SERVICES = ["iam", "notifications"]

_ALLOW_NAME = "sim2real-notif-allow-lists"
_DENY_NAME = "sim2real-notif-deny-hubs"

# The tail of a denial: a console link and an API pointer naming one per-request authorization
# id, the single value of the message read back from the response.
_POINTER = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(\w+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (\w+)\Z"
)


def _teardown(undo, *not_found):
    """Run ``undo()`` as a cleanup; any refusal but the resource's own not-found raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _within(ctx, cap_s):
    left = ctx.time_left()
    return max(5.0, min(cap_s, (cap_s if left is None else left) - 20.0))


def _call_in_new_session(ctx, sts, role_arn, session_name, op, want_refusal):
    """Run notifications ``op`` in a fresh session of the role until the answer settles.

    A session taken before a policy change lands keeps the earlier answer, so every attempt takes
    a new one. ``want_refusal`` returns the settled (code, message) and fails on a success; without
    it the settled response is returned once the not-yet-effective refusal stops.
    """
    deadline = time.monotonic() + _within(ctx, 180.0)
    last = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            notif = ctx.client(
                "notifications",
                region="us-east-1",
                creds={
                    "aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"],
                },
            )
            result = getattr(notif, op)()
            last = ("success", result)
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        propagating = last[0] in ("AccessDenied", "UnrecognizedClientException")
        if not propagating:
            if want_refusal(last):
                return last
            if last[0] != "AccessDeniedException" and last[0] != "success":
                raise AssertionError(f"{op} answered an unexpected refusal {last!r}")
        if time.monotonic() > deadline:
            break
        time.sleep(min(3.0 * (attempt + 1), 20.0))
    raise AssertionError(f"{op} as the role did not settle within 10 attempts; last {last!r}")


def _put(iam, role_name, name, effect, actions):
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": effect, "Action": actions, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=name, PolicyDocument=json.dumps(document))
    return document


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny on notifications:ListNotificationHubs refuses that call despite a wildcard
    Allow, with the explicit-deny message; the Allow still serves its other actions, and removing
    the Deny lets the same call through."""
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

    allow = _put(iam, role_name, _ALLOW_NAME, "Allow", ["notifications:List*"])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_ALLOW_NAME), "NoSuchEntity"
    ))
    deny = _put(iam, role_name, _DENY_NAME, "Deny", "notifications:ListNotificationHubs")
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_DENY_NAME), "NoSuchEntity"
    ))
    for name, document in ((_ALLOW_NAME, allow), (_DENY_NAME, deny)):
        stored = iam.get_role_policy(RoleName=role_name, PolicyName=name)["PolicyDocument"]
        assert stored == document, f"inline policy {name} was stored as {stored!r}"

    session_name = ctx.unique_name("s-")
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"

    listed = _call_in_new_session(
        ctx, sts, role_arn, session_name, "list_notification_configurations",
        lambda got: got[0] == "success",
    )[1]
    assert isinstance(listed.get("notificationConfigurations"), list), (
        f"ListNotificationConfigurations under the wildcard Allow returned {listed!r}"
    )

    action = "notifications:ListNotificationHubs"
    resource = f"arn:aws:notifications:us-east-1:{ctx.account}:*"
    code, msg = _call_in_new_session(
        ctx, sts, role_arn, session_name, "list_notification_hubs",
        lambda got: got[0] == "AccessDeniedException" and "explicit deny" in got[1],
    )
    expected = (
        f"User: {principal} is not authorized to perform: {action} on resource: {resource} "
        f"with an explicit deny in an identity-based policy"
    )
    tail = _POINTER.search(msg)
    if tail and tail.group(1) == tail.group(2):
        expected += tail.group(0)
    assert (code, msg) == ("AccessDeniedException", expected), (
        f"ListNotificationHubs under the explicit Deny answered {(code, msg)!r}"
    )

    iam.delete_role_policy(RoleName=role_name, PolicyName=_DENY_NAME)
    remaining = iam.list_role_policies(RoleName=role_name)["PolicyNames"]
    assert remaining == [_ALLOW_NAME], f"after removing the Deny the role holds {remaining!r}"
    hubs = _call_in_new_session(
        ctx, sts, role_arn, session_name, "list_notification_hubs",
        lambda got: got[0] == "success",
    )[1]
    assert isinstance(hubs.get("notificationHubs"), list), (
        f"ListNotificationHubs once the Deny was removed returned {hubs!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
