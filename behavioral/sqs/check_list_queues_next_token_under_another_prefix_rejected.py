"""list-queues-next-token-under-another-prefix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queues-next-token-under-another-prefix-rejected"
GROUP = "listing"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_TOKEN_REFUSED = (
    "Invalid NextToken value. If you are passing in NextToken, you must not change the other "
    "request parameters."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the queue's own not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListQueues NextToken issued for one QueueNamePrefix is refused under another prefix, while
    the same token under its own prefix pages on to the queues not yet listed.
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-lq-tok-")
    paged = [f"{stem}-a{i}" for i in range(3)]
    other = f"{stem}-b0"
    urls = {}
    for name in paged + [other]:
        url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
        assert url.endswith(f"/{ctx.account}/{name}"), (
            f"CreateQueue answered a URL of {len(url)} characters that does not end in the queue path"
        )
        urls[name] = url

    want = {urls[n] for n in paged}
    deadline = time.monotonic() + 60
    while True:
        listed = set(sqs.list_queues(QueueNamePrefix=f"{stem}-a", MaxResults=1000).get("QueueUrls", []))
        if want <= listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == want, f"the paged prefix listed {len(listed)} queue(s), expected its {len(want)}"

    first = sqs.list_queues(QueueNamePrefix=f"{stem}-a", MaxResults=1)
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"a one-queue page of three carried NextToken {token!r}"

    got = _refusal(lambda: sqs.list_queues(QueueNamePrefix=f"{stem}-b", MaxResults=1, NextToken=token))
    assert got == ("InvalidParameterValue", _TOKEN_REFUSED), f"the token under another prefix was answered {got!r}"

    page = first.get("QueueUrls", [])
    assert len(page) == 1 and set(page) <= want, (
        f"a MaxResults=1 page listed {len(page)} queue(s), expected one of the {len(want)} under the prefix"
    )
    rest = sqs.list_queues(QueueNamePrefix=f"{stem}-a", MaxResults=1000, NextToken=token).get("QueueUrls", [])
    unlisted = want - set(page)
    assert len(rest) == len(unlisted) and set(rest) == unlisted, (
        f"the continuation listed {len(rest)} queue(s), {len(set(rest) & set(page))} of them from the "
        f"first page; expected exactly the {len(unlisted)} the first page did not list"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
