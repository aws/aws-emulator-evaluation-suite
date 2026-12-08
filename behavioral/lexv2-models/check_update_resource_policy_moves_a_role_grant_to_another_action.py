"""update-resource-policy-moves-a-role-grant-to-another-action."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resource-policy-moves-a-role-grant-to-another-action"
GROUP = "resource-policy"
SERVICES = ["lexv2-models"]

_TAG = {"Key": "sim2real", "Value": CHECK}
# Run-specific ARNs inside an error message, each recognised by its shape.
_ARN_SHAPES = (
    (re.compile(r"arn:aws[a-z-]*:sts::\d{12}:assumed-role/[\w+=,.@-]+/policy-subject"),
     "{session}"),
    (re.compile(r"arn:aws[a-z-]*:lex:[a-z0-9-]+:\d{12}:bot/[0-9A-Z]{10}"), "{bot}"),
)


def _wait_budget(ctx, reserve_s: float = 90.0, floor_s: float = 30.0) -> float:
    """Seconds one wait may take: what the runner leaves, less the cleanup reserve, never under the floor."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 300.0) - reserve_s)


def _poll(ctx, read, what: str):
    """Call ``read`` until it returns something truthy; read first, then 2 s apart."""
    deadline = time.monotonic() + _wait_budget(ctx)
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last observation {last!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises, each ARN in the message that has its
    expected shape replaced by a placeholder; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        for shape, placeholder in _ARN_SHAPES:
            message = shape.sub(placeholder, message)
        return exc.response["Error"]["Code"], message
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone(fn, *not_found: str):
    """A cleanup that runs ``fn`` and treats only the resource's own not-found codes as done."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return undo


def _make_role(iam, name: str, principal: dict) -> str:
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    return iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                           Tags=[_TAG])["Role"]["Arn"]


def _delete_bot(ctx, lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def absent():
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(ctx, absent, f"bot {bot_id} to finish deleting")


def _create_bot(ctx, lex, name: str, role_arn: str) -> str:
    """CreateBot, retried while IAM has not yet let the service assume the new role."""
    for attempt in range(8):
        try:
            return lex.create_bot(
                botName=name, roleArn=role_arn, dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300, botTags={_TAG["Key"]: _TAG["Value"]},
            )["botId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _assume(ctx, sts, role_arn: str) -> dict:
    """Credentials of a session of ``role_arn``, retried while the new trust policy propagates."""
    for attempt in range(8):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="policy-subject")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _allowed(call) -> bool:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessDeniedException":
            return False
        raise
    return True


def _grant(sid: str, principal: str, action: str, resource: str) -> dict:
    return {"Sid": sid, "Effect": "Allow", "Principal": {"AWS": principal},
            "Action": action, "Resource": resource}


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replacing a bot's resource policy moves a role's access: the action the new document grants
    starts working for the role and the one only the old document granted is denied again.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    lex = ctx.client("lexv2-models")

    service_role = ctx.unique_name("sim2real-behav-lexsvc-")
    service_arn = _make_role(iam, service_role, {"Service": "lexv2.amazonaws.com"})
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=service_role), "NoSuchEntity"))
    subject_role = ctx.unique_name("sim2real-behav-lexsub-")
    subject_arn = _make_role(iam, subject_role, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=subject_role), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-behav-lexpol-")
    bot_id = _create_bot(ctx, lex, bot_name, service_arn)
    ctx.on_cleanup(_gone(lambda: _delete_bot(ctx, lex, bot_id), "ResourceNotFoundException"))
    _poll(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"] == "Available",
          f"bot {bot_name} to become Available")
    bot_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"

    creds = _assume(ctx, sts, subject_arn)
    as_subject = ctx.client("lexv2-models", creds=creds)

    def denial(action: str) -> tuple:
        return ("AccessDeniedException",
                "User: {session} is not authorized to perform: lex:" + action + " on resource: "
                "{bot} because no identity-based policy allows the lex:" + action + " action")

    def recognized():
        answer = _refusal(lambda: as_subject.describe_bot(botId=bot_id))
        return None if answer[0] == "UnrecognizedClientException" else answer

    # A new role's session can be unrecognized for a moment after STS issues it.
    got = _poll(ctx, recognized, "the role's session to be recognized")
    assert got == denial("DescribeBot"), (
        f"before any policy, the role's DescribeBot gave {got!r}"
    )

    first = lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [_grant("ReadBot", subject_arn, "lex:DescribeBot", bot_arn)]}))
    ctx.on_cleanup(_gone(lambda: lex.delete_resource_policy(resourceArn=bot_arn),
                         "ResourceNotFoundException"))
    assert first["revisionId"] == "1", f"a new policy started at revision {first['revisionId']!r}"

    _poll(ctx, lambda: _allowed(lambda: as_subject.describe_bot(botId=bot_id)),
          "the role's DescribeBot to be allowed by the first policy")
    seen = as_subject.describe_bot(botId=bot_id)
    assert seen["botName"] == bot_name, f"the role read bot name {seen['botName']!r}"
    got = _refusal(lambda: as_subject.list_bot_locales(botId=bot_id, botVersion="DRAFT"))
    assert got == denial("ListBotLocales"), (
        f"under the first policy, the role's ListBotLocales gave {got!r}"
    )

    second = lex.update_resource_policy(resourceArn=bot_arn, policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [_grant("ListLocales", subject_arn, "lex:ListBotLocales", bot_arn)]}))
    assert second["resourceArn"] == bot_arn, f"the update named {second['resourceArn']!r}"
    assert second["revisionId"] == "2", f"the replacement stored revision {second['revisionId']!r}"

    stored = lex.describe_resource_policy(resourceArn=bot_arn)
    statements = json.loads(stored["policy"])["Statement"]
    assert [(s["Sid"], s["Action"]) for s in statements] == [("ListLocales", "lex:ListBotLocales")], (
        f"the stored policy holds {statements!r} after the replacement"
    )
    assert stored["revisionId"] == "2", f"DescribeResourcePolicy read revision {stored['revisionId']!r}"

    _poll(ctx, lambda: _allowed(
        lambda: as_subject.list_bot_locales(botId=bot_id, botVersion="DRAFT")),
        "the role's ListBotLocales to be allowed by the replacement")
    locales = as_subject.list_bot_locales(botId=bot_id, botVersion="DRAFT")
    assert locales["botId"] == bot_id and locales.get("botLocaleSummaries") == [], (
        f"the role listed {locales.get('botLocaleSummaries')!r} for a bot with no locales"
    )
    _poll(ctx, lambda: not _allowed(lambda: as_subject.describe_bot(botId=bot_id)),
          "the role's DescribeBot to lose the grant the replacement dropped")
    got = _refusal(lambda: as_subject.describe_bot(botId=bot_id))
    assert got == denial("DescribeBot"), (
        f"after the replacement, the role's DescribeBot gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
