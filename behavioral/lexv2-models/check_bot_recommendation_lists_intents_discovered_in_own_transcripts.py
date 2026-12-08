"""bot-recommendation-lists-intents-discovered-in-own-transcripts."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bot-recommendation-lists-intents-discovered-in-own-transcripts"
GROUP = "bot-recommendation"
SERVICES = ["lexv2-models"]

_RECOMMENDATION_WAIT_S = 1500
_PROPAGATION_WAIT_S = 20
_ID = re.compile(r"^[0-9a-zA-Z]{10}$")
_CONVERSATIONS = 28
_BLOCKS_PER_CONVERSATION = 4

# Each topic: customer openers, the detail the agent asks for, and the customer's detail answers.
_TOPICS = [
    (
        ["Where is my order right now", "I want to check the status of my order",
         "Can you tell me when my package will arrive", "My order has not shown up yet"],
        "Sure, what is the order number?",
        ["It is order 4417", "The order number is 5820", "Order 3391 please", "It's 7702"],
    ),
    (
        ["I forgot my password", "I need to reset my password",
         "I can't log in to my account", "Please help me change my password"],
        "I can help with that. What is the username on the account?",
        ["My username is river.stone", "It is user maple42", "The username is quietfox",
         "Username sunny.day"],
    ),
    (
        ["I want to cancel my subscription", "Please cancel my membership",
         "How do I stop my monthly plan", "I would like to end my subscription"],
        "I'm sorry to hear that. Which plan are you on?",
        ["The premium plan", "I have the basic plan", "It's the family plan", "The annual plan"],
    ),
    (
        ["I would like a refund", "Can I get my money back for an item",
         "I want to return something and get refunded", "I was charged twice and need a refund"],
        "Of course. Which order is the refund for?",
        ["Order 6614", "The order number is 2208", "It was order 9135", "Order 4470"],
    ),
    (
        ["I need to book an appointment", "Can I schedule a visit",
         "I want to make a reservation for a service visit", "Please set up an appointment for me"],
        "What day works best for you?",
        ["Tuesday morning", "Next Friday afternoon", "Monday at ten", "Thursday after lunch"],
    ),
    (
        ["Can I change my delivery date", "I need my delivery moved to another day",
         "Please reschedule my delivery", "I won't be home for the delivery, can we move it"],
        "No problem. Which day would you prefer?",
        ["Saturday please", "Wednesday would be better", "Any day next week", "This Sunday"],
    ),
]


def _block(topic: int, variant: int, turn: int) -> list[dict]:
    """Ten turns in which the customer raises one topic and the agent resolves it."""
    openers, ask, details = _TOPICS[topic]
    lines = [
        ("AGENT", "Thanks for contacting support, how can I help you today?"),
        ("CUSTOMER", openers[variant % len(openers)]),
        ("AGENT", ask),
        ("CUSTOMER", details[variant % len(details)]),
        ("AGENT", "Thank you, give me a moment to look that up."),
        ("CUSTOMER", "Okay, thanks."),
        ("AGENT", "All done, that has been taken care of for you."),
        ("CUSTOMER", "Great, that is exactly what I needed."),
        ("AGENT", "Is there anything else I can help with?"),
        ("CUSTOMER", "Yes, one more thing."),
    ]
    return [
        {"ParticipantId": role, "Id": f"t{turn + i:04d}", "Content": text}
        for i, (role, text) in enumerate(lines)
    ]


def _transcript(n: int) -> dict:
    """One conversation in the documented input format, raising four topics."""
    turns: list[dict] = []
    for b in range(_BLOCKS_PER_CONVERSATION):
        turns.extend(_block((n + b) % len(_TOPICS), n + 3 * b, len(turns)))
    return {
        "Participants": [
            {"ParticipantId": "AGENT", "ParticipantRole": "AGENT"},
            {"ParticipantId": "CUSTOMER", "ParticipantRole": "CUSTOMER"},
        ],
        "Version": "1.1.0",
        "ContentMetadata": {"RedactionTypes": ["PII"], "Output": "Raw"},
        "CustomerMetadata": {"ContactId": f"conversation-{n:04d}"},
        "Transcript": turns,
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


def _wait_bot_status(lex, bot_id: str, want: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = lex.describe_bot(botId=bot_id)["botStatus"]
        if status == want:
            return
        assert status not in ("Failed", "Inactive"), f"bot reached {status!r} waiting for {want!r}"
        assert time.monotonic() < deadline, f"bot still {status!r} after {budget_s}s"
        time.sleep(2)


def _wait_locale_status(lex, bot_id: str, want: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US")[
            "botLocaleStatus"
        ]
        if status == want:
            return
        assert status != "Failed", f"locale reached Failed waiting for {want!r}"
        assert time.monotonic() < deadline, f"locale still {status!r} after {budget_s}s"
        time.sleep(2)


def _delete_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bot still describes {budget_s}s after DeleteBot")
        time.sleep(2)


def _settle_recommendation(lex, bot_id: str, rec_id: str, budget_s: float) -> None:
    """Stop a recommendation still running and wait for a terminal status before the bot goes."""
    terminal = {"Available", "Failed", "Stopped", "Deleted"}
    key = {"botId": bot_id, "botVersion": "DRAFT", "localeId": "en_US", "botRecommendationId": rec_id}
    status = lex.describe_bot_recommendation(**key)["botRecommendationStatus"]
    if status in terminal:
        return
    if status != "Stopping":
        lex.stop_bot_recommendation(**key)
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        status = lex.describe_bot_recommendation(**key)["botRecommendationStatus"]
        if status in terminal:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"recommendation still {status!r} {budget_s}s after stopping it")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A recommendation over the caller's own bucket transcripts lists its discovered intents, and
    the transcripts associated with the top intent are written ones sharing one written topic.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/designing-import.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    bucket = ctx.unique_name("sim2real-behav-lexrec-")
    role_name = ctx.unique_name("sim2real-behav-lexrec-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read_transcripts = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="read-transcripts", PolicyDocument=json.dumps(read_transcripts)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-transcripts"),
        "NoSuchEntity",
    ))

    create = {"Bucket": bucket}
    # A bucket in us-east-1 is created without a LocationConstraint; every other Region names it.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    turns = 0
    for n in range(_CONVERSATIONS):
        doc = _transcript(n)
        turns += len(doc["Transcript"])
        s3.put_object(
            Bucket=bucket, Key=f"transcripts/conversation-{n:04d}.json",
            Body=json.dumps(doc).encode(), ContentType="application/json",
        )
    assert turns >= 1000, f"only {turns} turns were written; the designer requires 1,000"

    bot_name = ctx.unique_name("sim2real-behav-lexrec-bot-")
    bot_id = None
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            # A role IAM has not yet propagated to the Lex principal is refused at create.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    ctx.on_cleanup(_teardown(lambda b=bot_id: _delete_bot(lex, b, 300), "ResourceNotFoundException"))
    _wait_bot_status(lex, bot_id, "Available", 120)

    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId="en_US", nluIntentConfidenceThreshold=0.4
    )
    _wait_locale_status(lex, bot_id, "NotBuilt", 120)

    # fixed-wait: Lex assumes the new role only once IAM has propagated its trust policy, and no
    # read reports that; a recommendation started earlier fails rather than being refused.
    time.sleep(_PROPAGATION_WAIT_S)
    started = lex.start_bot_recommendation(
        botId=bot_id, botVersion="DRAFT", localeId="en_US",
        transcriptSourceSetting={"s3BucketTranscriptSource": {
            "s3BucketName": bucket,
            "pathFormat": {"objectPrefixes": ["transcripts"]},
            "transcriptFormat": "Lex",
        }},
    )
    rec_id = started["botRecommendationId"]
    ctx.on_cleanup(_teardown(
        lambda r=rec_id: _settle_recommendation(lex, bot_id, r, 600), "ResourceNotFoundException"
    ))
    assert _ID.match(rec_id), f"botRecommendationId {rec_id!r} is not a 10-character id"
    assert started["botRecommendationStatus"] in ("Processing", "Downloading", "Available"), (
        f"a new recommendation started as {started['botRecommendationStatus']!r}"
    )

    key = {"botId": bot_id, "botVersion": "DRAFT", "localeId": "en_US", "botRecommendationId": rec_id}
    left = ctx.time_left()
    budget = _RECOMMENDATION_WAIT_S if left is None else max(60.0, min(_RECOMMENDATION_WAIT_S, left - 420))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        described = lex.describe_bot_recommendation(**key)
        status = described["botRecommendationStatus"]
        if status in ("Available", "Failed", "Stopped"):
            break
        assert time.monotonic() < deadline, f"recommendation still {status!r} after {budget:.0f}s"
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    assert status == "Available", (
        f"recommendation ended {status!r}, failureReasons {described.get('failureReasons')!r}"
    )

    intents: list[dict] = []
    token = None
    while True:
        page = lex.list_recommended_intents(**key, maxResults=20, **({"nextToken": token} if token else {}))
        assert page["botId"] == bot_id, f"botId echoed as {page['botId']!r}"
        assert page["botVersion"] == "DRAFT", f"botVersion echoed as {page['botVersion']!r}"
        assert page["localeId"] == "en_US", f"localeId echoed as {page['localeId']!r}"
        assert page["botRecommendationId"] == rec_id, (
            f"botRecommendationId echoed as {page['botRecommendationId']!r}"
        )
        intents.extend(page["summaryList"])
        token = page.get("nextToken")
        if not token:
            break

    assert intents, "an Available recommendation over six recurring topics listed no intents"
    for item in intents:
        assert _ID.match(item["intentId"]), f"recommended intentId {item['intentId']!r} is malformed"
        assert item["intentName"], f"recommended intent {item!r} has no name"
        assert item["sampleUtterancesCount"] >= 1, (
            f"recommended intent {item['intentName']!r} has {item['sampleUtterancesCount']!r} utterances"
        )
    ids = [i["intentId"] for i in intents]
    assert len(set(ids)) == len(ids), f"an intent id was listed twice: {sorted(ids)!r}"
    discovered = described["botRecommendationResults"]["statistics"]["intents"]["discoveredIntentCount"]
    assert discovered == len(intents), (
        f"DescribeBotRecommendation counts {discovered!r} discovered intents, "
        f"ListRecommendedIntents listed {len(intents)}"
    )

    top = intents[0]
    found = lex.search_associated_transcripts(
        **key, filters=[{"name": "IntentId", "values": [top["intentId"]]}], maxResults=100,
    )
    assert found["botId"] == bot_id, f"botId echoed as {found['botId']!r}"
    assert found["botRecommendationId"] == rec_id, (
        f"botRecommendationId echoed as {found['botRecommendationId']!r}"
    )
    texts = [t["transcript"] for t in found["associatedTranscripts"]]
    assert texts, f"no transcript is associated with recommended intent {top['intentName']!r}"
    written = [line for openers, _, details in _TOPICS for line in openers + details]
    for text in texts:
        assert any(line in text for line in written), (
            f"an associated transcript holds no customer line written to the bucket: {text[:300]!r}"
        )
    raised = [
        {t for t, (openers, _, _) in enumerate(_TOPICS) if any(o in text for o in openers)}
        for text in texts
    ]
    shared = set.intersection(*raised)
    assert shared, (
        f"the {len(texts)} transcripts associated with {top['intentName']!r} share no written "
        f"topic; topics raised per transcript: {[sorted(r) for r in raised]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
