"""list-topic-rules-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topic-rules-unissued-next-token-rejected"
GROUP = "topic-rule-listing"
SERVICES = ["iot"]

_UNISSUED = "c2ltMnJlYWwtbm90LWEtdG9rZW4tZnJvbS10aGlzLWxpc3Rpbmc="


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTopicRules refuses a nextToken it never issued, while the token it did issue still
    pages to the second rule, so a client cannot resume a listing from a made-up position.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-tk").replace("-", "_")
    topic = f"sim2real/{stem}/events"
    names = [f"{stem}_a", f"{stem}_b"]
    for name in names:
        iot.create_topic_rule(
            ruleName=name,
            topicRulePayload={"sql": f"SELECT * FROM '{topic}'", "actions": []},
            tags=f"sim2real={CHECK}",
        )
        ctx.on_cleanup(lambda n=name: iot.delete_topic_rule(ruleName=n))

    # Wait until both rules are listed before paging through them.
    deadline = time.monotonic() + 90
    while True:
        first = iot.list_topic_rules(topic=topic, maxResults=1)
        token = first.get("nextToken")
        if token and len(first.get("rules", [])) == 1:
            second = iot.list_topic_rules(topic=topic, maxResults=1, nextToken=token)
            seen = [r["ruleName"] for r in first["rules"] + second.get("rules", [])]
            if sorted(seen) == sorted(names):
                break
        if time.monotonic() > deadline:
            raise AssertionError(f"after 90 s the first page was {first!r}")
        time.sleep(2)

    got = _refusal(lambda: iot.list_topic_rules(topic=topic, maxResults=1, nextToken=_UNISSUED))
    assert got == ("InvalidRequestException", "Error decoding page token"), f"unissued token refused with {got!r}"

    again = iot.list_topic_rules(topic=topic, maxResults=1, nextToken=token)
    assert [r["ruleName"] for r in again.get("rules", [])] == [
        r["ruleName"] for r in second["rules"]
    ], f"the issued token now returns {again.get('rules')!r}, before it returned {second['rules']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
