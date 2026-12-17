"""list-topics-without-list-topics-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topics-without-list-topics-permission-rejected"
GROUP = "auth"
SERVICES = ["sns"]

_TAG = "list-topics-permission"
_LIST_POLICY = "may-list-topics"
_READ_POLICY = "may-read-own-topic"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _allow(action: str, resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    })


def _role_session(ctx, iam, sts, name: str, partition: str) -> dict:
    """A role this account may assume, with no policy yet; returns its session's client creds."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName="lister")
            break
        except ClientError as exc:
            # A new role's trust policy takes a few seconds to become assumable.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    creds = out["Credentials"]
    return {
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }


def _topic_arns(sns) -> set[str]:
    return {t["TopicArn"] for page in sns.get_paginator("list_topics").paginate()
            for t in page["Topics"]}


def _until_listed(sns, own: str) -> set[str]:
    """Bounded retry while a granted permission propagates; returns the listed topic ARNs."""
    for attempt in range(10):
        try:
            arns = _topic_arns(sns)
            if own in arns:
                return arns
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AuthorizationError":
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the role's ListTopics never listed its own topic after the grant")


def _until_refused(sns) -> tuple[str, str]:
    """Bounded retry while a removed permission propagates; returns the refusal (code, message)."""
    for attempt in range(10):
        try:
            _topic_arns(sns)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("ListTopics kept succeeding after the role's ListTopics grant was removed")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTopics is refused AuthorizationError for a role whose policies no longer allow
    sns:ListTopics, while its other grant still works, and lists again once the grant returns.
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-snslist-")

    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": _TAG}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic: sns.delete_topic(TopicArn=a), "NotFound"))

    partition = topic.split(":")[1]
    creds = _role_session(ctx, iam, sts, name, partition)
    iam.put_role_policy(RoleName=name, PolicyName=_READ_POLICY,
                        PolicyDocument=_allow("sns:GetTopicAttributes", topic))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(
        RoleName=n, PolicyName=_READ_POLICY), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_LIST_POLICY,
                        PolicyDocument=_allow("sns:ListTopics", "*"))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(
        RoleName=n, PolicyName=_LIST_POLICY), "NoSuchEntity"))
    as_role = ctx.client("sns", creds=creds)

    assert topic in _until_listed(as_role, topic), "the granted role must list its own topic"

    iam.delete_role_policy(RoleName=name, PolicyName=_LIST_POLICY)
    code, message = _until_refused(as_role)
    assert code == "AuthorizationError", f"ListTopics without the grant gave code {code!r}"
    # The caller's session ARN and the account-scoped resource ARN between these parts vary by run.
    assert message.startswith("User: arn:") and message.endswith(
        " because no identity-based policy allows the SNS:ListTopics action"
    ), f"ListTopics without the grant gave message {message!r}"
    assert " is not authorized to perform: SNS:ListTopics on resource: arn:" in message, (
        f"the refusal must name the SNS:ListTopics action, got {message!r}"
    )

    kept = as_role.get_topic_attributes(TopicArn=topic)["Attributes"]["TopicArn"]
    assert kept == topic, f"the role's remaining grant read back {kept!r}, not its topic"

    iam.put_role_policy(RoleName=name, PolicyName=_LIST_POLICY,
                        PolicyDocument=_allow("sns:ListTopics", "*"))
    assert topic in _until_listed(as_role, topic), "restoring the grant must let the role list"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
