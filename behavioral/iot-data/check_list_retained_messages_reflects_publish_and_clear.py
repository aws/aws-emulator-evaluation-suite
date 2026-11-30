"""list-retained-messages-reflects-publish-and-clear."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-retained-messages-reflects-publish-and-clear"
GROUP = "retained-message-listing"
SERVICES = ["iot-data"]


def _whole_listing(iot_data) -> dict[str, dict]:
    """Every retained summary in the account, keyed by topic, following nextToken to the end."""
    found: dict[str, dict] = {}
    token = None
    while True:
        page = (iot_data.list_retained_messages(nextToken=token) if token
                else iot_data.list_retained_messages())
        for entry in page.get("retainedTopics", []):
            found[entry["topic"]] = entry
        token = page.get("nextToken")
        if not token:
            return found


def _listing_until(iot_data, accept, what: str, budget_s: float = 45.0) -> dict[str, dict]:
    """Re-read the whole listing until ``accept(listing)`` holds; raise naming ``what`` if not."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = _whole_listing(iot_data)
        if accept(listing):
            return listing
        if time.monotonic() > deadline:
            raise AssertionError(f"within {budget_s:.0f}s the listing never showed {what}")
        time.sleep(1.5)


def _get_refusal(iot_data, topic: str) -> tuple[str, str]:
    """(code, message) GetRetainedMessage answers for ``topic``; a success raises."""
    try:
        found = iot_data.get_retained_message(topic=topic)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"GetRetainedMessage still served {topic!r}: {found!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Topics just published with RETAIN show up in ListRetainedMessages with the size, QoS and
    timestamp GetRetainedMessage reports; an empty retained publish removes only its own topic.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    iot_data = ctx.client("iot-data")
    base = ctx.unique_name("sim2real-iotdata-raw-")
    sent = {
        f"{base}/telemetry": (b"21.5C", 0),
        f"{base}/status": (b'{"door":"closed","battery":87}', 1),
        f"{base}/alerts/low": (b"x" * 300, 1),
    }
    for topic, (payload, qos) in sent.items():
        iot_data.publish(topic=topic, payload=payload, retain=True, qos=qos)
        ctx.on_cleanup(lambda t=topic: iot_data.publish(topic=t, payload=b"", retain=True))

    listing = _listing_until(iot_data, lambda lst: set(sent) <= set(lst),
                             "all three topics just published")
    for topic, (payload, qos) in sent.items():
        summary = listing[topic]
        assert summary["payloadSize"] == len(payload), (
            f"{topic!r}: listed payloadSize {summary['payloadSize']!r}, published {len(payload)}"
        )
        assert summary["qos"] == qos, f"{topic!r}: listed qos {summary['qos']!r}, published {qos}"
        held = iot_data.get_retained_message(topic=topic)
        assert held["payload"] == payload, (
            f"{topic!r}: GetRetainedMessage served {held['payload']!r}, published {payload!r}"
        )
        assert summary["lastModifiedTime"] == held["lastModifiedTime"], (
            f"{topic!r}: the listing and the read disagree on lastModifiedTime: "
            f"{summary['lastModifiedTime']!r} vs {held['lastModifiedTime']!r}"
        )

    cleared = f"{base}/status"
    iot_data.publish(topic=cleared, payload=b"", retain=True)
    kept = set(sent) - {cleared}
    after = _listing_until(iot_data, lambda lst: cleared not in lst,
                           f"the cleared topic {cleared!r} gone")
    assert kept <= set(after), (
        f"clearing one topic removed others too: {sorted(kept - set(after))!r} are missing"
    )
    got = _get_refusal(iot_data, cleared)
    assert got == ("ResourceNotFoundException", "Retained message not found"), (
        f"GetRetainedMessage on the cleared topic answered {got!r}"
    )
    for topic in kept:
        assert iot_data.get_retained_message(topic=topic)["payload"] == sent[topic][0], (
            f"{topic!r} lost its retained payload when a sibling topic was cleared"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
