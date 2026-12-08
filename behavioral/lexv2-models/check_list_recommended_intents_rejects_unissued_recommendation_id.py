"""list-recommended-intents-rejects-unissued-recommendation-id."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-recommended-intents-rejects-unissued-recommendation-id"
GROUP = "bot-recommendation"
SERVICES = ["lexv2-models"]

_LOCALE = {"botVersion": "DRAFT", "localeId": "en_US"}
_TERMINAL = ("Available", "Failed", "Stopped", "Deleted")

# Customer requests per subject, each paired with the agent's follow-up and the customer's reply.
_SUBJECTS = {
    "balance": (
        ["What is the balance on my checking account", "How much money do I have left",
         "Tell me my current account balance", "I want to know my balance"],
        "Which account would you like the balance for?",
        ["My checking account", "The savings one", "Checking please", "My main account"],
    ),
    "card": (
        ["My debit card was stolen", "I lost my card and need it blocked",
         "Please freeze my credit card", "Someone took my wallet with my card"],
        "I can block it now. What are the last four digits of the card?",
        ["It ends in 1188", "The last four are 7340", "Ending 5521", "It is 9063"],
    ),
    "transfer": (
        ["I want to send money to my sister", "Transfer funds to my savings",
         "Move two hundred dollars to another account", "Can I wire money today"],
        "How much would you like to transfer?",
        ["Two hundred dollars", "Fifty dollars", "One thousand dollars", "Seventy five dollars"],
    ),
    "address": (
        ["I moved and need to update my address", "Change the mailing address on my account",
         "My home address is different now", "Please update where you send my statements"],
        "Sure, what is the new street address?",
        ["12 Harbor Lane", "48 Willow Court", "301 Pine Street", "7 Meadow Road"],
    ),
    "loan": (
        ["I would like to apply for a car loan", "What are your rates for a personal loan",
         "Can I borrow money for a home repair", "I am interested in a small loan"],
        "What amount are you hoping to borrow?",
        ["About ten thousand", "Five thousand dollars", "Around twenty thousand", "Three thousand"],
    ),
    "statement": (
        ["I need a copy of last month's statement", "Send me my bank statement",
         "Where can I find my monthly statement", "Can you email my latest statement"],
        "Which month do you need?",
        ["March", "Last month", "October please", "The one from January"],
    ),
}


def _conversation(n: int) -> dict:
    """A conversation in the Lex transcript input format covering four of the subjects."""
    names = sorted(_SUBJECTS)
    turns: list[tuple[str, str]] = []
    for k in range(4):
        asks, follow_up, replies = _SUBJECTS[names[(n + k) % len(names)]]
        pick = (n + 2 * k) % 4
        turns += [
            ("AGENT", "Hello, you have reached the bank. What can I do for you?"),
            ("CUSTOMER", asks[pick]),
            ("AGENT", follow_up),
            ("CUSTOMER", replies[pick]),
            ("AGENT", "One moment while I take care of that."),
            ("CUSTOMER", "Sure."),
            ("AGENT", "That is done for you now."),
            ("CUSTOMER", "Thank you very much."),
            ("AGENT", "Can I help with anything else?"),
            ("CUSTOMER", "Actually, yes."),
        ]
    return {
        "Participants": [
            {"ParticipantId": "AGENT", "ParticipantRole": "AGENT"},
            {"ParticipantId": "CUSTOMER", "ParticipantRole": "CUSTOMER"},
        ],
        "Version": "1.1.0",
        "ContentMetadata": {"RedactionTypes": ["PII"], "Output": "Raw"},
        "CustomerMetadata": {"ContactId": f"call-{n:03d}"},
        "Transcript": [
            {"ParticipantId": who, "Id": f"turn-{i:03d}", "Content": said}
            for i, (who, said) in enumerate(turns)
        ],
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, label: str, budget_s: float, cap_s: float = 5.0):
    """Poll ``read()`` with growing pauses until ``done(value)``; return the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{label} still {value!r} after {budget_s:.0f}s"
        time.sleep(pause)
        pause = min(pause * 1.5, cap_s)


def _remove_bot(lex, bot_id: str) -> None:
    """DeleteBot, then wait until it is gone so the role and bucket it uses outlive it."""
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def gone() -> bool:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _until(gone, bool, "deleted bot", 300)


def _finish_recommendation(lex, key: dict) -> None:
    """Stop the recommendation if it still runs and wait for a terminal status."""
    status = lex.describe_bot_recommendation(**key)["botRecommendationStatus"]
    if status in _TERMINAL:
        return
    if status != "Stopping":
        lex.stop_bot_recommendation(**key)
    _until(
        lambda: lex.describe_bot_recommendation(**key)["botRecommendationStatus"],
        lambda s: s in _TERMINAL, "stopping recommendation", 600, 20.0,
    )


def _drop_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(
            Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed], "Quiet": True}
        )
    s3.delete_bucket(Bucket=bucket)


def _all_recommended(lex, key: dict) -> list[str]:
    ids: list[str] = []
    extra: dict = {}
    while True:
        page = lex.list_recommended_intents(**key, maxResults=50, **extra)
        ids += [s["intentId"] for s in page["summaryList"]]
        if not page.get("nextToken"):
            return ids
        extra = {"nextToken": page["nextToken"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a bot locale whose own transcript recommendation is Available, ListRecommendedIntents
    serves intents for the issued recommendation id and refuses an id the locale never issued
    as ResourceNotFoundException; ListBotRecommendations names the issued id and not that one.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    bucket = ctx.unique_name("sim2real-behav-lexunissued-")
    role = ctx.unique_name("sim2real-behav-lexunissued-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "lexv2.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="transcript-read",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="transcript-read"), "NoSuchEntity"
    ))

    # us-east-1 takes no LocationConstraint; every other Region requires it.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    written = 0
    for n in range(30):
        doc = _conversation(n)
        written += len(doc["Transcript"])
        s3.put_object(Bucket=bucket, Key=f"calls/call-{n:03d}.json", Body=json.dumps(doc).encode())
    assert written >= 1000, f"{written} turns written; a recommendation needs at least 1,000"

    bot_id = None
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-behav-lexunissued-bot-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            # CreateBot refuses a role that IAM has not yet made assumable by Lex.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_teardown(lambda b=bot_id: _remove_bot(lex, b), "ResourceNotFoundException"))
    _until(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
           "bot", 120)
    lex.create_bot_locale(botId=bot_id, nluIntentConfidenceThreshold=0.4, **_LOCALE)
    _until(lambda: lex.describe_bot_locale(botId=bot_id, **_LOCALE)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "locale", 120)

    # fixed-wait: no read shows when Lex can assume the new role; a recommendation started
    # before that fails in the service instead of being refused.
    time.sleep(20)
    issued = lex.start_bot_recommendation(
        botId=bot_id, **_LOCALE,
        transcriptSourceSetting={"s3BucketTranscriptSource": {
            "s3BucketName": bucket, "pathFormat": {"objectPrefixes": ["calls"]},
            "transcriptFormat": "Lex",
        }},
    )["botRecommendationId"]
    key = {"botId": bot_id, **_LOCALE, "botRecommendationId": issued}
    ctx.on_cleanup(_teardown(lambda: _finish_recommendation(lex, key), "ResourceNotFoundException"))

    left = ctx.time_left()
    wait_s = 1500.0 if left is None else max(60.0, min(1500.0, left - 420))
    final = _until(lambda: lex.describe_bot_recommendation(**key),
                   lambda d: d["botRecommendationStatus"] in _TERMINAL,
                   "recommendation", wait_s, 30.0)
    assert final["botRecommendationStatus"] == "Available", (
        f"recommendation ended {final['botRecommendationStatus']!r}: {final.get('failureReasons')!r}"
    )

    unissued = issued
    while unissued == issued:
        unissued = uuid.uuid4().hex[:10].upper()

    served = _all_recommended(lex, key)
    assert served, "the Available recommendation serves no recommended intents"

    summaries = lex.list_bot_recommendations(botId=bot_id, **_LOCALE)["botRecommendationSummaries"]
    named = {s["botRecommendationId"]: s["botRecommendationStatus"] for s in summaries}
    assert named.get(issued) == "Available", f"the issued recommendation lists as {named!r}"
    assert unissued not in named, f"a never-issued recommendation id is listed: {named!r}"

    got = _refusal(lambda: lex.list_recommended_intents(
        botId=bot_id, **_LOCALE, botRecommendationId=unissued
    ))
    assert got == ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist"), (
        f"ListRecommendedIntents for a never-issued recommendation id answered {got!r}"
    )

    again = _all_recommended(lex, key)
    assert sorted(again) == sorted(served), (
        f"after the refusal the issued recommendation serves {len(again)} intents, "
        f"before it {len(served)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
