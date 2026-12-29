"""tagged-create-custom-action-without-tag-permission-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tagged-create-custom-action-without-tag-permission-denied"
GROUP = "authorization"
SERVICES = ["chatbot", "iam"]

_POLICY = "custom-action-author"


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


def _author_policy(*actions: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": list(actions), "Resource": "*"},
    ]})


def _once_allowed(fn):
    """``fn()``, retried while a fresh role policy has not reached authorization yet."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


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
    """CreateCustomAction with Tags also needs chatbot:TagResource: without it the create is
    refused and no action exists; once the role may tag, the same tagged create succeeds.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_chatbot.html
    """
    chatbot = ctx.client("chatbot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-xsvc-cbauth-")[:64]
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
                        PolicyDocument=_author_policy("chatbot:CreateCustomAction"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
                             "NoSuchEntity"))

    session_name = ctx.unique_name("cbauth")[:64]
    author, session_arn = _session(ctx, role_arn, session_name)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}", (
        f"AssumeRole named an unexpected session ARN: {session_arn!r}"
    )

    plain_name = ctx.unique_name("sim2real-xsvc-pl").replace("-", "")[:64]
    plain_arn = _once_allowed(lambda: author.create_custom_action(
        ActionName=plain_name, Definition={"CommandText": "sns list-topics"},
    ))["CustomActionArn"]
    ctx.on_cleanup(_teardown(lambda: chatbot.delete_custom_action(CustomActionArn=plain_arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:chatbot::{ctx.account}:custom-action/{plain_name}",
                        plain_arn), f"CreateCustomAction answered an unexpected ARN: {plain_arn!r}"

    tagged_name = ctx.unique_name("sim2real-xsvc-tg").replace("-", "")[:64]
    tagged_arn = f"{plain_arn.rsplit('/', 1)[0]}/{tagged_name}"
    # Registered before the refused create, so an action a lax target makes anyway is removed.
    ctx.on_cleanup(_teardown(lambda: chatbot.delete_custom_action(CustomActionArn=tagged_arn),
                             "ResourceNotFoundException"))
    tagged_tags = [{"TagKey": "sim2real", "TagValue": CHECK}]
    code, message = _refusal(lambda: author.create_custom_action(
        ActionName=tagged_name, Definition={"CommandText": "sns list-topics"}, Tags=tagged_tags,
    ))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: chatbot:TagResource on resource: "
        f"{tagged_arn} because no identity-based policy allows the chatbot:TagResource action",
    ), f"the tagged create without chatbot:TagResource gave {(code, message)!r}"

    absent_code, absent_message = _refusal(lambda: chatbot.get_custom_action(CustomActionArn=tagged_arn))
    assert (absent_code, absent_message) == (
        "ResourceNotFoundException",
        f"sdk action [{tagged_name}] not found for account [{ctx.account}]",
    ), f"after the refused create, reading the action gave {(absent_code, absent_message)!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_author_policy("chatbot:CreateCustomAction",
                                                      "chatbot:TagResource"))
    made = _once_allowed(lambda: author.create_custom_action(
        ActionName=tagged_name, Definition={"CommandText": "sns list-topics"}, Tags=tagged_tags,
    ))["CustomActionArn"]
    assert made == tagged_arn, f"the permitted tagged create answered {made!r}, expected {tagged_arn!r}"
    listed = chatbot.list_tags_for_resource(ResourceARN=tagged_arn)["Tags"]
    assert {"TagKey": "sim2real", "TagValue": CHECK} in listed, (
        f"the permitted tagged create carries tags {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
