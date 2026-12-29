"""resource-tag-condition-denies-custom-action-with-other-tag-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-condition-denies-custom-action-with-other-tag-value"
GROUP = "condition-keys"
SERVICES = ["chatbot", "iam"]

_TAG_KEY = "sim2real-team"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _new_action(ctx, chatbot, team: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-ca").replace("-", "")[:64]
    arn = chatbot.create_custom_action(
        ActionName=name,
        Definition={"CommandText": "sns list-topics"},
        Tags=[{"TagKey": _TAG_KEY, "TagValue": team}, {"TagKey": "sim2real", "TagValue": CHECK}],
    )["CustomActionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: chatbot.delete_custom_action(CustomActionArn=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:chatbot::{ctx.account}:custom-action/{name}", arn), (
        f"CreateCustomAction answered an ARN of an unexpected form: {arn!r}"
    )
    return arn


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


def _get_until_allowed(client, arn: str) -> dict:
    """GetCustomAction, retried while a fresh policy or tag has not reached authorization yet."""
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed chatbot:GetCustomAction only where aws:ResourceTag matches reads the matching
    action, is refused the action tagged otherwise, and reads it once its tag is changed to match.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_chatbot.html
    """
    chatbot = ctx.client("chatbot")
    iam = ctx.client("iam")
    allowed_team = ctx.unique_name("blue")
    other_team = ctx.unique_name("green")

    allowed_arn = _new_action(ctx, chatbot, allowed_team)
    other_arn = _new_action(ctx, chatbot, other_team)

    role_name = ctx.unique_name("sim2real-xsvc-cbtag-")[:64]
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
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "chatbot:GetCustomAction",
        "Resource": "*",
        "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": allowed_team}},
    }]}
    iam.put_role_policy(RoleName=role_name, PolicyName="tag-scoped-read",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="tag-scoped-read"),
        "NoSuchEntity"))

    session_name = ctx.unique_name("cbtag")[:64]
    scoped, session_arn = _session(ctx, role_arn, session_name)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}", (
        f"AssumeRole named an unexpected session ARN: {session_arn!r}"
    )

    got = _get_until_allowed(scoped, allowed_arn)
    assert got["CustomActionArn"] == allowed_arn, (
        f"the matching-tag read returned {got.get('CustomActionArn')!r}, expected {allowed_arn!r}"
    )

    code, message = _refusal(lambda: scoped.get_custom_action(CustomActionArn=other_arn))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: chatbot:GetCustomAction on resource: "
        f"{other_arn} because no identity-based policy allows the chatbot:GetCustomAction action",
    ), f"reading the action tagged {other_team!r} gave {(code, message)!r}"

    still = chatbot.get_custom_action(CustomActionArn=other_arn)["CustomAction"]
    assert still["CustomActionArn"] == other_arn, (
        f"the refused action no longer reads back to its owner: {still.get('CustomActionArn')!r}"
    )

    chatbot.tag_resource(ResourceARN=other_arn, Tags=[{"TagKey": _TAG_KEY, "TagValue": allowed_team}])
    now = _get_until_allowed(scoped, other_arn)
    assert now["CustomActionArn"] == other_arn, (
        f"after retagging, the read returned {now.get('CustomActionArn')!r}, expected {other_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
