"""bot-policy-explicit-deny-overrides-identity-allow-for-build-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-policy-explicit-deny-overrides-identity-allow-for-build-rejected"
GROUP = "resource-policy"
SERVICES = ["iam", "lexv2-models", "sts"]

_LOCALE = "en_US"
_DRAFT = "DRAFT"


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
    """``(code, message)`` of the error ``fn`` raises; a success raises instead.

    A new session's token can be unknown to the service for a few seconds, so that answer is retried.
    """
    for attempt in range(10):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnrecognizedClientException" and attempt < 9:
                time.sleep(min(2 ** attempt, 15))
                continue
            return code, exc.response["Error"].get("Message", "")
        raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")
    raise AssertionError("unreachable")


def _until(ctx, read, what: str, reserve_s: float = 120.0):
    """Return the first truthy ``read()``, reading first and then every 2 s until the budget ends."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (left if left is not None else 300.0) - reserve_s)
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _new_role(iam, account: str, name: str, principal: dict) -> str:
    """Create a role trusting ``principal`` and return its ARN, checked against the name it was given."""
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert arn == f"arn:aws:iam::{account}:role/{name}", "CreateRole returned an ARN of another shape"
    return arn


_SESSION_ARN = re.compile(r"arn:aws:sts::[0-9]{12}:assumed-role/[\w+=,.@-]+/[\w+=,.@-]+")
_BOT_ARN = re.compile(r"arn:aws:lex:[a-z0-9-]+:[0-9]{12}:bot/[0-9A-Z]{10}")


def _shaped(got: tuple[str, str]) -> tuple[str, str]:
    """``(code, message)`` with the session and bot ARNs in the message replaced by their shape."""
    code, message = got
    return code, _BOT_ARN.sub("<bot-arn>", _SESSION_ARN.sub("<session-arn>", message))


def _session_creds(sts, role_arn: str, session: str) -> dict:
    """Credentials of a fresh session on ``role_arn``, retrying while its trust policy propagates."""
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session,
                                DurationSeconds=900)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _delete_bot(lex, bot_id: str) -> None:
    """Delete the bot and wait until DescribeBot no longer finds it, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 50
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bot still listed 50 s after DeleteBot")
        time.sleep(2)


def _put_bot_policy(lex, bot_arn: str, policy: dict) -> None:
    """Attach ``policy`` to the bot, retrying while Lex cannot yet see the new role it names."""
    for attempt in range(10):
        try:
            lex.create_resource_policy(resourceArn=bot_arn, policy=json.dumps(policy))
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _locale_status(lex, bot_id: str) -> str:
    return lex.describe_bot_locale(botId=bot_id, botVersion=_DRAFT,
                                   localeId=_LOCALE)["botLocaleStatus"]


def _identity_allow(iam, role: str, bot_arn: str) -> None:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lex:BuildBotLocale", "lex:DescribeBotLocale", "lex:ListIntents"],
        "Resource": bot_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="lex-build", PolicyDocument=json.dumps(doc))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An explicit Deny in a bot policy refuses a role session's BuildBotLocale even though the role's
    own policy allows it, starts no build, and once the bot policy is deleted the same call builds.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/security_iam_service-with-iam.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    lex = ctx.client("lexv2-models")

    bot_role = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_role_arn = _new_role(iam, ctx.account, bot_role, {"Service": "lexv2.amazonaws.com"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=bot_role), "NoSuchEntity"))

    builder = ctx.unique_name("sim2real-xsvc-lexdny-")
    builder_arn = _new_role(iam, ctx.account, builder, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=builder), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-xsvc-bot-")
    bot_id = None
    for attempt in range(10):  # the new bot role may not be assumable by Lex yet
        try:
            bot_id = lex.create_bot(
                botName=bot_name, roleArn=bot_role_arn, dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda b=bot_id: _delete_bot(lex, b))
    assert re.fullmatch(r"[0-9A-Z]{10}", bot_id or ""), "CreateBot returned a botId of another shape"
    _until(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"] == "Available", "bot Available")

    lex.create_bot_locale(botId=bot_id, botVersion=_DRAFT, localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(ctx, lambda: _locale_status(lex, bot_id) == "NotBuilt", "locale NotBuilt")
    lex.create_intent(intentName="TrackParcel", botId=bot_id, botVersion=_DRAFT, localeId=_LOCALE,
                      sampleUtterances=[{"utterance": "track my parcel"},
                                        {"utterance": "where is the parcel"}])

    bot_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    _identity_allow(iam, builder, bot_arn)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=builder, PolicyName="lex-build"),
                             "NoSuchEntity"))

    deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "StopBuilderBuilding", "Effect": "Deny", "Principal": {"AWS": builder_arn},
        "Action": ["lex:BuildBotLocale", "lex:ListIntents"], "Resource": bot_arn}]}
    _put_bot_policy(lex, bot_arn, deny)
    ctx.on_cleanup(_teardown(lambda: lex.delete_resource_policy(resourceArn=bot_arn),
                             "ResourceNotFoundException"))

    session = "denied-builder"
    creds = _session_creds(sts, builder_arn, session)
    lex_as_builder = ctx.client("lexv2-models", creds=creds)

    def _readable():
        try:
            return _locale_status(lex_as_builder, bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("AccessDeniedException",
                                                 "UnrecognizedClientException"):
                return None
            raise

    # The identity policy is the positive control: the session reads the locale it may not build.
    seen = _until(ctx, _readable, "the role's identity policy to let the session read the locale")
    assert seen == "NotBuilt", f"the session read locale status {seen!r}, expected NotBuilt"

    def _denied_listing():
        try:
            lex_as_builder.list_intents(botId=bot_id, botVersion=_DRAFT, localeId=_LOCALE)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException":
                return True
            raise
        return False

    # ListIntents shares the Deny statement, so its refusal shows the bot policy is in force.
    _until(ctx, _denied_listing, "the bot policy's Deny to reach ListIntents")

    def _build():
        return lex_as_builder.build_bot_locale(botId=bot_id, botVersion=_DRAFT, localeId=_LOCALE)

    got = _refusal(_build)
    assert _shaped(got) == (
        "AccessDeniedException",
        "User: <session-arn> is not authorized to perform: lex:BuildBotLocale on resource: <bot-arn> "
        "with an explicit deny in a resource-based policy"), (
        f"a build the bot policy denies and the role allows answered {_shaped(got)!r}")
    assert _locale_status(lex, bot_id) == "NotBuilt", "the refused build still started a build"

    lex.delete_resource_policy(resourceArn=bot_arn)
    # The listing the same Deny refused answers again once the removal is in force.
    _until(ctx, lambda: not _denied_listing(), "the removed Deny to stop refusing ListIntents")
    started = None
    for attempt in range(10):  # the removed Deny stops applying within a bounded delay
        try:
            started = _build()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert started["botLocaleStatus"] in ("Building", "ReadyExpressTesting", "Built"), (
        f"the build after the Deny was removed answered status {started['botLocaleStatus']!r}")
    final = _until(ctx, lambda: (s := _locale_status(lex, bot_id)) in ("Built", "Failed") and s,
                   "the session's build to finish")
    assert final == "Built", f"the build started after removing the Deny ended {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
