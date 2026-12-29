"""requested-region-condition-matches-us-east-1-endpoint."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "requested-region-condition-matches-us-east-1-endpoint"
GROUP = "authorization"
SERVICES = ["iam", "notifications"]

_POLICY_NAME = "sim2real-notif-region-scoped"
# User Notifications serves its control plane from us-east-1 only.
_SERVING_REGION = "us-east-1"
# Any other Region: a grant conditioned on it must never match a User Notifications request.
_OTHER_REGION = "eu-west-1"

# A denial may end with a console link and an API pointer that carry the same per-request
# authorization id; the id is the one value read back from the response.
_POINTER = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(\w+) for complete details, or call the GetRequestAuthorizationDetails "
    r"API with the following authorization id: (\w+)\Z"
)


def _teardown(undo, *not_found):
    """A cleanup for ``undo()`` that raises on every refusal except the resource's not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _bounded(ctx, cap_s):
    left = ctx.time_left()
    return max(5.0, min(cap_s, (cap_s if left is None else left) - 20.0))


def _role(ctx, iam, region):
    """A role whose one inline policy allows ListNotificationConfigurations only in ``region``."""
    name = ctx.unique_name("sim2real-xsvc-notif-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "notifications:ListNotificationConfigurations",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:RequestedRegion": region}},
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))
    stored = iam.get_role_policy(RoleName=name, PolicyName=_POLICY_NAME)["PolicyDocument"]
    assert stored == document, f"the inline policy for {region} was stored as {stored!r}"
    return name, arn


def _list_as(ctx, sts, role_arn, session_name, settled):
    """ListNotificationConfigurations in a new session of the role per attempt, until ``settled``.

    A session taken before its role's grant lands keeps the earlier answer, hence one per attempt.
    """
    deadline = time.monotonic() + _bounded(ctx, 180.0)
    last = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            notif = ctx.client(
                "notifications",
                region=_SERVING_REGION,
                creds={
                    "aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"],
                },
            )
            last = ("success", notif.list_notification_configurations())
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        if last[0] not in ("AccessDenied", "UnrecognizedClientException") and settled(last):
            return last
        if time.monotonic() > deadline:
            break
        time.sleep(min(3.0 * (attempt + 1), 20.0))
    raise AssertionError(f"ListNotificationConfigurations did not settle in 10 attempts; last {last!r}")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """User Notifications requests carry aws:RequestedRegion us-east-1: a grant conditioned on that
    Region authorizes them, and the same grant conditioned on another Region does not."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    # The twin is granted first, so once the later grant serves, the twin's has landed too.
    other_name, other_arn = _role(ctx, iam, _OTHER_REGION)
    _, serving_arn = _role(ctx, iam, _SERVING_REGION)

    served = _list_as(ctx, sts, serving_arn, ctx.unique_name("s-"), lambda got: got[0] == "success")
    assert isinstance(served[1].get("notificationConfigurations"), list), (
        f"the {_SERVING_REGION}-conditioned grant returned {served[1]!r}"
    )

    session_name = ctx.unique_name("s-")
    code, msg = _list_as(ctx, sts, other_arn, session_name, lambda got: got[0] != "success")
    principal = f"arn:aws:sts::{ctx.account}:assumed-role/{other_name}/{session_name}"
    action = "notifications:ListNotificationConfigurations"
    resource = f"arn:aws:notifications:{_SERVING_REGION}:{ctx.account}:configuration/*"
    expected = (
        f"User: {principal} is not authorized to perform: {action} on resource: {resource} "
        f"because no identity-based policy allows the {action} action"
    )
    tail = _POINTER.search(msg)
    if tail and tail.group(1) == tail.group(2):
        expected += tail.group(0)
    assert (code, msg) == ("AccessDeniedException", expected), (
        f"the {_OTHER_REGION}-conditioned grant answered {(code, msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
