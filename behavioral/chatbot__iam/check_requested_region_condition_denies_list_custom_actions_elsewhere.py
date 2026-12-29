"""requested-region-condition-denies-list-custom-actions-elsewhere."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "requested-region-condition-denies-list-custom-actions-elsewhere"
GROUP = "condition-keys"
SERVICES = ["chatbot", "iam"]

_POLICY = "region-pinned-list"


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


def _pinned(operator: str, region: str) -> str:
    """Allow ListCustomActions only when aws:RequestedRegion compares to ``region`` by ``operator``."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "chatbot:ListCustomActions",
        "Resource": "*",
        "Condition": {operator: {"aws:RequestedRegion": region}},
    }]})


def _all_actions(client) -> list[str]:
    arns: list[str] = []
    kwargs: dict = {}
    while True:
        page = client.list_custom_actions(**kwargs)
        arns.extend(page["CustomActions"])
        if not page.get("NextToken"):
            return arns
        kwargs = {"NextToken": page["NextToken"]}


def _list_once_allowed(client) -> list[str]:
    """Every custom action ARN, retried while the latest policy has not reached authorization."""
    delay = 1.0
    for attempt in range(10):
        try:
            return _all_actions(client)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 8.0)
    raise AssertionError("unreachable")


def _refusal_once_effective(client) -> tuple[str, str]:
    """The (code, message) ListCustomActions is refused with, read once the new policy applies."""
    delay = 1.0
    for attempt in range(10):
        try:
            result = client.list_custom_actions()
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", "")
        if attempt == 9:
            raise AssertionError(f"ListCustomActions stayed allowed outside the region: {result!r}")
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
    """Chatbot honours the global aws:RequestedRegion key: a role allowed ListCustomActions only in
    the endpoint's Region lists there, and is refused once the allow names every other Region.

    Reference: https://docs.aws.amazon.com/chatbot/latest/adminguide/security-iam.html
    """
    chatbot = ctx.client("chatbot")
    iam = ctx.client("iam")

    action_name = ctx.unique_name("sim2real-xsvc-rr").replace("-", "")[:64]
    action_arn = chatbot.create_custom_action(
        ActionName=action_name,
        Definition={"CommandText": "logs describe-log-groups"},
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["CustomActionArn"]
    ctx.on_cleanup(_teardown(lambda: chatbot.delete_custom_action(CustomActionArn=action_arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:chatbot::{ctx.account}:custom-action/{action_name}",
                        action_arn), (
        f"CreateCustomAction answered an unexpected ARN: {action_arn!r}"
    )

    role_name = ctx.unique_name("sim2real-xsvc-cbrr-")[:64]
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
                        PolicyDocument=_pinned("StringEquals", ctx.region))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
                             "NoSuchEntity"))

    session_name = ctx.unique_name("cbrr")[:64]
    scoped, session_arn = _session(ctx, role_arn, session_name)
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}", (
        f"AssumeRole named an unexpected session ARN: {session_arn!r}"
    )

    listed = _list_once_allowed(scoped)
    assert action_arn in listed, (
        f"the in-Region listing holds {len(listed)} action(s) and not the one just created"
    )

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_pinned("StringNotEquals", ctx.region))
    code, message = _refusal_once_effective(scoped)
    partition = action_arn.split(":")[1]
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: chatbot:ListCustomActions on resource: "
        f"arn:{partition}:chatbot:{ctx.region}:{ctx.account}:custom-action/* because no "
        f"identity-based policy allows "
        f"the chatbot:ListCustomActions action",
    ), f"listing with the allow pinned away from {ctx.region!r} gave {(code, message)!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_pinned("StringEquals", ctx.region))
    relisted = _list_once_allowed(scoped)
    assert action_arn in relisted, (
        f"after restoring the in-Region allow the listing of {len(relisted)} lacks the created action"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
