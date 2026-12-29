"""publish-with-altered-session-token-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "publish-with-altered-session-token-rejected"
GROUP = "auth"
SERVICES = ["iot-data"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _assume(sts, role_arn: str, session: str) -> dict:
    """Temporary credentials for the role, retried while its trust policy propagates."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900)[
                "Credentials"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _publish_retained(ctx, creds: dict, topic: str, payload: bytes) -> None:
    """Retained publish signed with ``creds``, retried while the role's inline policy propagates."""
    client = ctx.client(
        "iot-data",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    for attempt in range(10):
        try:
            client.publish(topic=topic, qos=1, retain=True, payload=payload)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _altered(token: str) -> str:
    """The token with one character in its middle replaced by a different one."""
    mid = len(token) // 2
    swap = "A" if token[mid] != "A" else "B"
    return token[:mid] + swap + token[mid + 1:]


def _retained_until(data, topic: str, expected: bytes, *, budget_s: float = 30.0) -> bytes:
    """GetRetainedMessage for ``topic``, polled until it holds ``expected``; returns the last payload."""
    deadline = time.monotonic() + budget_s
    while True:
        payload = data.get_retained_message(topic=topic)["payload"]
        if payload == expected or time.monotonic() > deadline:
            return payload
        time.sleep(1)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A publish signed with a session token altered in one character is refused 403 Forbidden and
    stores nothing, while the same publish with the issued token is accepted and retained.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/cwl-format.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    data = ctx.client("iot-data")

    topic = f"sim2real/token/{ctx.unique_name('sim2real-tok-')}"
    role = ctx.unique_name("sim2real-iot-tok-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    publish_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iot:Publish", "iot:RetainPublish"],
                "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/{topic}",
            }
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="retained-publish", PolicyDocument=json.dumps(publish_policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="retained-publish"), "NoSuchEntity")
    )
    # An empty retained payload clears the topic's retained message.
    ctx.on_cleanup(lambda: data.publish(topic=topic, qos=1, retain=True, payload=b""))

    issued = _assume(sts, role_arn, ctx.unique_name("sim2real-tok-"))

    _publish_retained(ctx, issued, topic, b"first-accepted")
    stored = _retained_until(data, topic, b"first-accepted")
    assert stored == b"first-accepted", (
        f"the retained message after the accepted publish is {stored!r}, expected b'first-accepted'"
    )

    forged = ctx.client(
        "iot-data",
        creds={
            "aws_access_key_id": issued["AccessKeyId"],
            "aws_secret_access_key": issued["SecretAccessKey"],
            "aws_session_token": _altered(issued["SessionToken"]),
        },
    )
    code, message, status = _refusal(
        lambda: forged.publish(topic=topic, qos=1, retain=True, payload=b"altered-token")
    )
    assert (code, message, status) == ("ForbiddenException", "Forbidden", 403), (
        f"a publish with an altered session token was refused with {(code, message, status)!r}, "
        "expected ('ForbiddenException', 'Forbidden', 403)"
    )

    after_refusal = data.get_retained_message(topic=topic)
    assert after_refusal["payload"] == b"first-accepted", (
        f"after the refused publish the retained message is {after_refusal['payload']!r}; "
        "the refused payload must not be stored"
    )

    _publish_retained(ctx, issued, topic, b"second-accepted")
    final = _retained_until(data, topic, b"second-accepted")
    assert final == b"second-accepted", (
        f"the identical publish with the issued token left {final!r} retained, "
        "expected b'second-accepted'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
