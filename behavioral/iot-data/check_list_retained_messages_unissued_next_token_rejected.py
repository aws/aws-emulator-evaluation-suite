"""list-retained-messages-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-retained-messages-unissued-next-token-rejected"
GROUP = "retained-message-listing"
SERVICES = ["iot-data"]

FORGED_TOKEN = "c2ltMnJlYWwtZm9yZ2VkLXBhZ2UtY3Vyc29y"
EXPECTED_CODE = "InvalidRequestException"
EXPECTED_MESSAGE = "unknown"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _clear_retained(iot_data, topic: str) -> None:
    """An empty retained publish deletes the retained message on ``topic``."""
    iot_data.publish(topic=topic, payload=b"", retain=True)


def _first_token(iot_data, wanted: set[str], budget_s: float = 30.0) -> str:
    """A nextToken AWS issued on a one-entry page, once both of ``wanted`` are listed."""
    deadline = time.monotonic() + budget_s
    while True:
        seen: set[str] = set()
        token = None
        first_token = None
        while True:
            kwargs = {"maxResults": 1}
            if token:
                kwargs["nextToken"] = token
            page = iot_data.list_retained_messages(**kwargs)
            seen.update(e["topic"] for e in page.get("retainedTopics", []))
            token = page.get("nextToken")
            if first_token is None:
                first_token = token
            if not token or wanted <= seen:
                break
        if wanted <= seen and first_token:
            return first_token
        if time.monotonic() > deadline:
            raise AssertionError(
                f"setup: the two retained topics never both appeared in the listing; saw "
                f"{len(wanted & seen)} of 2, first page token present={first_token is not None}"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListRetainedMessages refuses a nextToken it never issued with InvalidRequestException,
    while a nextToken it did issue on a one-entry page is accepted and returns the next page.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdata_ListRetainedMessages.html
    """
    iot_data = ctx.client("iot-data")
    base = ctx.unique_name("sim2real-iotdata-tok-")
    topics = [f"{base}/first", f"{base}/second"]
    for topic in topics:
        iot_data.publish(topic=topic, payload=b"cursor-seed", retain=True, qos=0)
        ctx.on_cleanup(lambda t=topic: _clear_retained(iot_data, t))

    issued = _first_token(iot_data, set(topics))

    # Positive control: the token AWS issued is accepted and yields a page.
    page = iot_data.list_retained_messages(maxResults=1, nextToken=issued)
    entries = page.get("retainedTopics")
    assert isinstance(entries, list) and len(entries) == 1, (
        f"an issued nextToken with maxResults=1 should return one entry, got {entries!r}"
    )

    got = _refusal(lambda: iot_data.list_retained_messages(maxResults=1,
                                                            nextToken=FORGED_TOKEN))
    assert got == (EXPECTED_CODE, EXPECTED_MESSAGE), (
        f"an unissued nextToken should be refused with {(EXPECTED_CODE, EXPECTED_MESSAGE)!r}, "
        f"got {got!r}"
    )

    # The refusal left the listing usable: the first page still answers.
    again = iot_data.list_retained_messages(maxResults=1)
    assert len(again.get("retainedTopics", [])) == 1, (
        f"the first page after the refusal should still hold one entry, got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
