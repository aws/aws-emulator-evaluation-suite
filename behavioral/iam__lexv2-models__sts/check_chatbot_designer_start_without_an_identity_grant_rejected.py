"""chatbot-designer-start-without-an-identity-grant-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chatbot-designer-start-without-an-identity-grant-rejected"
GROUP = "identity-policy"
SERVICES = ["iam", "lexv2-models", "sts"]

_SESSION = "bot-designer"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denial(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises.

    A token minted moments ago may not be recognised yet, so that one answer is retried.
    """
    for attempt in range(8):
        try:
            got = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "UnrecognizedClientException" and attempt < 7:
                time.sleep(min(1.5 * 2 ** attempt, 20))
                continue
            return err["Code"], err.get("Message", "")
        raise AssertionError(f"the call was expected to be refused but returned {got!r}")
    raise AssertionError("no answer after the bounded retries")


def _once_allowed(fn):
    """``fn()`` once the grant it relies on applies; a refusal is retried a bounded number of times."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    raise AssertionError("no answer after the bounded retries")


def _poll(ctx, probe, what: str):
    """First truthy ``probe()``; reads now, then every 2 s, bounded by the check's budget."""
    left = ctx.time_left()
    limit = 240.0 if left is None else max(20.0, min(240.0, left - 90.0))
    end = time.monotonic() + limit
    while True:
        value = probe()
        if value:
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen within {limit:.0f} s")
        time.sleep(2)


def _role(iam, account: str, name: str, trusted: dict) -> str:
    """Create the role and return its ARN, checked to be this account's role of that name."""
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Principal": trusted, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{account}:role/{re.escape(name)}", arn or ""), (
        f"CreateRole answered an ARN that is not this account's role {name!r}")
    return arn


def _remove_bot(lex, bot_id: str) -> None:
    """Delete the bot unless it is already gone, then wait for DescribeBot to stop finding it."""
    try:
        lex.describe_bot(botId=bot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    end = time.monotonic() + 45
    while time.monotonic() < end:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still described 45 s after DeleteBot")


def _drop_alias(lex, bot_id: str, alias_id: str) -> None:
    """Delete the alias unless DescribeBotAlias already reports it gone."""
    try:
        lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    lex.delete_bot_alias(botId=bot_id, botAliasId=alias_id, skipResourceInUseCheck=True)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBotRecommendation is authorized as itself and the Create and Delete Intent, Slot and SlotType
    actions: a session lacking any one is refused naming it, and one holding exactly those seven passes
    authorization to the locale lookup, which refuses a bot without the locale before any job starts.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/designing.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/security_iam_id-based-policy-examples.html
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    runtime_role = ctx.unique_name("sim2real-xsvc-lexrt-")
    runtime_arn = _role(iam, ctx.account, runtime_role, {"Service": "lexv2.amazonaws.com"})
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runtime_role), "NoSuchEntity"))
    part = runtime_arn.split(":")[1]

    writes = [f"lex:{verb}{noun}" for verb in ("Create", "Delete")
              for noun in ("Intent", "Slot", "SlotType")]
    designer_actions = ["lex:StartBotRecommendation"] + writes
    grants = {"none": [], "designer": designer_actions}
    grants.update({f"without {a}": [g for g in designer_actions if g != a] for a in writes})
    roles = {}
    for kind, actions in grants.items():
        name = ctx.unique_name("sim2real-xsvc-lexdsg-")
        trusted = {"AWS": f"arn:{part}:iam::{ctx.account}:root"}
        roles[kind] = (name, _role(iam, ctx.account, name, trusted))
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        if actions:
            doc = {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": actions,
                "Resource": f"arn:{part}:lex:{ctx.region}:{ctx.account}:bot/*"}]}
            iam.put_role_policy(RoleName=name, PolicyName="designer",
                                PolicyDocument=json.dumps(doc))
            ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(
                RoleName=n, PolicyName="designer"), "NoSuchEntity"))

    # The bot never gets the en_US locale the start names, so no start can launch a designer job.
    bot_id = None
    for attempt in range(10):  # Lex refuses a runtime role it cannot see yet
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-designer-"), roleArn=runtime_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK})["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20))
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lex, b))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", bot_id or ""), (
        "CreateBot answered a botId that is not 10 letters and digits")
    _poll(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"] == "Available", "bot Available")
    bot_arn = f"arn:{part}:lex:{ctx.region}:{ctx.account}:bot/{bot_id}"
    transcripts = ctx.unique_name("sim2real-xsvc-transcripts-").lower()

    sts = ctx.client("sts")
    clients, callers = {}, {}
    for kind, (name, arn) in roles.items():
        assumed = None
        for attempt in range(10):  # each role's trust policy propagates
            try:
                assumed = sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION,
                                          DurationSeconds=900)
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                    raise
                time.sleep(min(1.5 * 2 ** attempt, 20))
        callers[kind] = assumed["AssumedRoleUser"]["Arn"]
        assert re.fullmatch(
                rf"arn:{part}:sts::{ctx.account}:assumed-role/{re.escape(name)}/{_SESSION}",
                callers[kind] or ""), "AssumeRole answered an AssumedRoleUser ARN of another form"
        c = assumed["Credentials"]
        clients[kind] = ctx.client("lexv2-models", creds={
            "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]})

    def denied(kind: str, action: str) -> tuple[str, str]:
        return ("AccessDeniedException",
                f"User: {callers[kind]} is not authorized to perform: {action} on resource: {bot_arn} "
                f"because no identity-based policy allows the {action} action")

    def start(kind: str) -> tuple[str, str]:
        return _denial(lambda: clients[kind].start_bot_recommendation(
            botId=bot_id, botVersion="DRAFT", localeId="en_US",
            transcriptSourceSetting={"s3BucketTranscriptSource": {
                "s3BucketName": transcripts, "transcriptFormat": "Lex",
                "pathFormat": {"objectPrefixes": ["conversations"]}}}))

    def settled(kind: str, unsettled: tuple[str, str]) -> tuple[str, str]:
        """The answer once the role's identity policy applies: retried while it is ``unsettled``."""
        got = start(kind)
        for attempt in range(9):
            if got != unsettled:
                break
            time.sleep(min(1.5 * 2 ** attempt, 20))
            got = start(kind)
        return got

    designer = settled("designer", denied("designer", "lex:StartBotRecommendation"))
    assert designer == (
        "PreconditionFailedException",
        "Failed to retrieve resource with name en_US since it does not exist"), (
        f"a session granted the designer actions answered {designer!r}")

    for missing in writes:
        kind = f"without {missing}"
        partial = settled(kind, denied(kind, "lex:StartBotRecommendation"))
        assert partial == denied(kind, missing), (
            f"a session granted every designer action but {missing} answered {partial!r}")

    bare = start("none")
    assert bare == denied("none", "lex:StartBotRecommendation"), (
        f"a session with no grant answered {bare!r}")

    locales = lex.list_bot_locales(botId=bot_id, botVersion="DRAFT").get("botLocaleSummaries", [])
    assert locales == [], f"the refused starts left the bot with locales {locales!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
