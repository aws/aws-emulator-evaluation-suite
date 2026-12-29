"""list-tags-outside-role-policy-configuration-arn-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-outside-role-policy-configuration-arn-denied"
GROUP = "permission-chain"
SERVICES = ["iam", "notifications"]

_ACTION = "notifications:ListTagsForResource"
_POLICY = "tags-of-one-configuration"
# Refusals a new session draws until its credentials and inline policy reach the service.
_NOT_YET = ("AccessDeniedException", "UnrecognizedClientException")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the refusal ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _tagger_session(ctx, sts, role_arn, budget_s):
    """A User Notifications client signed as the role, retried while its trust propagates."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-tags")["Credentials"]
            # User Notifications serves its control plane from us-east-1 for every Region.
            return ctx.client("notifications", region="us-east-1", creds={
                "aws_access_key_id": got["AccessKeyId"],
                "aws_secret_access_key": got["SecretAccessKey"],
                "aws_session_token": got["SessionToken"],
            })
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"the new role could not be assumed within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTagsForResource is authorized against the configuration ARN it names: a role allowed
    it on one configuration reaches the service there and is denied on any other.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    # Configuration ids in the documented [a-z0-9]{27} form that no account holds.
    granted = f"arn:{partition}:notifications::{ctx.account}:configuration/{uuid.uuid4().hex[:27]}"
    outside = f"arn:{partition}:notifications::{ctx.account}:configuration/{uuid.uuid4().hex[:27]}"

    role = ctx.unique_name("sim2real-xsvc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "iam-notifications"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": granted}],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName=_POLICY), "NoSuchEntity"))

    notif = _tagger_session(ctx, sts, role_arn, min(120.0, left / 4))

    # The inline policy reaches the new session after a propagation delay: the granted ARN is
    # refused until it does, then answers from the service itself.
    deadline = time.monotonic() + min(120.0, left / 4)
    pause = 1.0
    for _ in range(10):
        reached = _refusal(lambda: notif.list_tags_for_resource(arn=granted))
        if reached[0] not in _NOT_YET or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    unknown = ("NotFoundException", "Resource was not found")
    assert reached == unknown, (
        f"the granted configuration ARN should pass IAM and be unknown to the service: "
        f"expected {unknown!r}, got {reached!r}"
    )

    denied = _refusal(lambda: notif.list_tags_for_resource(arn=outside))
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/sim2real-tags"
    expected = (
        "AccessDeniedException",
        f"User: {principal} is not authorized to perform: {_ACTION} on resource: {outside} "
        f"because no identity-based policy allows the {_ACTION} action",
    )
    assert denied == expected, f"configuration outside the policy: expected {expected!r}, got {denied!r}"

    again = _refusal(lambda: notif.list_tags_for_resource(arn=granted))
    assert again == unknown, f"the granted ARN after the denial: expected {unknown!r}, got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
