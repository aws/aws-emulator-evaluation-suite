"""list-operations-treat-an-empty-next-token-as-the-first-page."""
from __future__ import annotations

import re
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-operations-treat-an-empty-next-token-as-the-first-page"
GROUP = "pagination"
SERVICES = ["sns", "sqs"]

_SANDBOX_REFUSAL = re.compile(
    r"Invalid parameter: The following parameters are null, empty or invalid: \['nextToken'\]"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an answer raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was answered instead of refused: {result!r}")


def _walk(call, items: str, key: str, token_name: str, start) -> tuple[int, Counter]:
    """Follow every page from ``start`` (None sends no token); return the first status and items."""
    kwargs = {} if start is None else {token_name: start}
    first_status = None
    seen: Counter = Counter()
    for _ in range(50):
        page = call(**kwargs)
        if first_status is None:
            first_status = page["ResponseMetadata"]["HTTPStatusCode"]
        seen.update(repr(e) if key is None else e[key] for e in page[items])
        token = page.get(token_name)
        if not token:
            return first_status, seen
        kwargs = {token_name: token}
    raise AssertionError(f"more than 50 pages from {call.__name__}")


def _same_walk(ctx, label: str, call, items: str, key, token_name: str, own=None) -> Counter:
    """Poll until the walk from an empty token equals the walk without one, holding ``own``."""
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 900.0) - 30))
    while True:
        status, from_empty = _walk(call, items, key, token_name, "")
        assert status == 200, f"{label} with an empty {token_name} answered HTTP {status}"
        _, from_none = _walk(call, items, key, token_name, None)
        if from_empty == from_none and (own is None or own <= set(from_none)):
            return from_none
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{label}: {len(from_empty)} item(s) from an empty {token_name}, "
                f"{len(from_none)} without one; own listed: "
                f"{own is None or own <= set(from_empty)}/{own is None or own <= set(from_none)}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Topic and subscription listings answer an empty NextToken with HTTP 200 and the same
    walk, own items included; the platform-application and opted-out listings answer it with
    HTTP 200; the sandbox and origination number listings refuse it, each with its own code.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-empty-token-")

    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    assert re.fullmatch(rf"arn:aws[-a-z]*:sqs:{ctx.region}:{ctx.account}:{re.escape(name)}",
                        queue_arn), f"QueueArn has an unexpected form: {queue_arn!r}"

    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(rf"arn:aws[-a-z]*:sns:{ctx.region}:{ctx.account}:{re.escape(name)}",
                        topic_arn), f"TopicArn has an unexpected form: {topic_arn!r}"

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic_arn)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}"
                        r"-[0-9a-f]{12}",
                        sub_arn), f"SubscriptionArn has an unexpected form: {sub_arn!r}"

    _same_walk(ctx, "ListTopics", sns.list_topics, "Topics", "TopicArn", "NextToken",
               own={topic_arn})
    _same_walk(ctx, "ListSubscriptions", sns.list_subscriptions, "Subscriptions",
               "SubscriptionArn", "NextToken", own={sub_arn})
    by_topic = _same_walk(
        ctx, "ListSubscriptionsByTopic",
        lambda **kw: sns.list_subscriptions_by_topic(TopicArn=topic_arn, **kw),
        "Subscriptions", "SubscriptionArn", "NextToken", own={sub_arn},
    )
    assert by_topic == Counter({sub_arn: 1}), (
        f"the topic lists {sum(by_topic.values())} subscription(s), expected exactly its one"
    )
    # No own platform application or opted-out number can be created here, so these two
    # listings grade only the HTTP 200 answer to an empty token.
    _same_walk(ctx, "ListPlatformApplications", sns.list_platform_applications,
               "PlatformApplications", "PlatformApplicationArn", "NextToken")
    _same_walk(ctx, "ListPhoneNumbersOptedOut", sns.list_phone_numbers_opted_out,
               "phoneNumbers", None, "nextToken")

    # The two SMS listings served by AWS End User Messaging refuse an empty token instead;
    # each answers the same call without the token.
    sandbox = sns.list_sms_sandbox_phone_numbers()
    assert isinstance(sandbox["PhoneNumbers"], list), f"no PhoneNumbers list: {sandbox!r}"
    code, msg = _refusal(lambda: sns.list_sms_sandbox_phone_numbers(NextToken=""))
    assert code == "InvalidParameter" and _SANDBOX_REFUSAL.match(msg), (
        f"ListSMSSandboxPhoneNumbers with an empty NextToken gave {(code, msg)!r}"
    )

    origination = sns.list_origination_numbers()
    assert isinstance(origination["PhoneNumbers"], list), f"no PhoneNumbers list: {origination!r}"
    got = _refusal(lambda: sns.list_origination_numbers(NextToken=""))
    assert got == ("ValidationException", "Invalid parameter: NextToken"), (
        f"ListOriginationNumbers with an empty NextToken gave {got!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
