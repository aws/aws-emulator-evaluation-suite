"""list-queues-prefix-wildcard-or-overlong-lists-nothing-and-is-not-refused."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-queues-prefix-wildcard-or-overlong-lists-nothing-and-is-not-refused"
GROUP = "state"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_NAME_MAX = 80


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(sqs, prefix):
    """Every queue URL ListQueues returns for ``prefix``, following NextToken."""
    urls, token = [], None
    while True:
        kw = {"QueueNamePrefix": prefix, "MaxResults": 1000}
        if token:
            kw["NextToken"] = token
        page = sqs.list_queues(**kw)
        urls.extend(page.get("QueueUrls", []))
        token = page.get("NextToken")
        if not token:
            return urls


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """QueueNamePrefix is a literal prefix that ListQueues never validates: '*' and '?' match no
    queue, and a prefix longer than any queue name lists nothing, all answered with an empty list.
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListQueues.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-lqwild-") + "-target"
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not the account and queue name path"
    )

    stem = name[: len(name) - len("-target")]
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    while url not in _listed(sqs, stem):
        assert time.monotonic() < deadline, f"ListQueues({stem!r}) never listed the queue"
        time.sleep(2)

    for wild in (stem + "*", stem + "-t?rget", stem + "-*"):
        got = _listed(sqs, wild)
        assert got == [], f"ListQueues({wild!r}) listed {len(got)} queue(s); no name holds that prefix"

    full = _listed(sqs, name)
    assert full == [url], f"the full name as prefix listed {len(full)} queue(s), expected only its own"
    overlong = (name + "x" * _NAME_MAX)[: _NAME_MAX + 1]
    got = _listed(sqs, overlong)
    assert got == [], f"an {len(overlong)}-character prefix listed {len(got)} queue(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
