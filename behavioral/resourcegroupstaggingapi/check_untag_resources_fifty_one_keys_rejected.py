"""untag-resources-fifty-one-keys-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resources-fifty-one-keys-rejected"
GROUP = "overly-permissive"
SERVICES = ["resourcegroupstaggingapi"]

# The documented maximum number of tag keys in one UntagResources request, a fixed API constant.
_KEYS_MAX = 50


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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _wait_for(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UntagResources with 50 tag keys removes every listed tag from the queue, while the 50-key list
    plus one more key is refused with ValidationException and removes none of them, held over a
    window three times the accepted request's measured removal latency.

    Reference: https://docs.aws.amazon.com/resourcegroupstagging/latest/APIReference/API_UntagResources.html
    """
    sqs = ctx.client("sqs")
    rgt = ctx.client("resourcegroupstaggingapi")

    name = ctx.unique_name("sim2real-rgt-untag-")
    removable = [f"label-{i:02d}" for i in range(_KEYS_MAX - 1)]
    labels = {k: "x" for k in removable}
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK, **labels})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", queue_arn), (
        f"QueueArn {queue_arn!r} does not name queue {name!r} in this account and region"
    )
    full = {"sim2real", *removable}

    def queue_keys() -> set[str]:
        return set(sqs.list_queue_tags(QueueUrl=url).get("Tags", {}))

    at_limit = removable + ["absent-a"]
    assert len(at_limit) == _KEYS_MAX, f"built {len(at_limit)} keys, expected {_KEYS_MAX}"

    def untag_at_limit(what: str) -> float:
        """Send the 50-key request, wait until the queue keeps only 'sim2real'; return the latency."""
        sent = time.monotonic()
        result = rgt.untag_resources(ResourceARNList=[queue_arn], TagKeys=at_limit)
        assert result["FailedResourcesMap"] == {}, (
            f"UntagResources with {_KEYS_MAX} keys ({what}) reported failures "
            f"{result['FailedResourcesMap']!r}, expected none"
        )
        _wait_for(queue_keys, lambda ks: ks == {"sim2real"},
                  f"the queue dropping the {_KEYS_MAX - 1} untagged keys ({what})", 120.0)
        return time.monotonic() - sent

    latency = untag_at_limit("control")

    sqs.tag_queue(QueueUrl=url, Tags=labels)
    _wait_for(queue_keys, lambda ks: ks == full, f"the queue holding all {len(full)} keys again", 120.0)

    over = at_limit + ["absent-b"]
    assert len(over) == _KEYS_MAX + 1, f"built {len(over)} keys, expected {_KEYS_MAX + 1}"
    got = _refusal(lambda: rgt.untag_resources(ResourceARNList=[queue_arn], TagKeys=over))
    expected = (
        f"1 validation error detected: Value '[{', '.join(over)}]' at 'tagKeys' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_KEYS_MAX}"
    )
    assert got == ("ValidationException", expected), (
        f"UntagResources with {len(over)} keys was answered {got!r}, expected ValidationException {expected!r}"
    )
    # Absence window: three times the control's measured removal latency, at least 10 s, so a
    # target that applied the refused request late would show the keys gone within it.
    window = max(3.0 * latency, 10.0)
    deadline = time.monotonic() + window
    reads = 0
    while True:
        kept = queue_keys()
        reads += 1
        assert kept == full, (
            f"read {reads} after the refused request shows keys {sorted(kept)!r}, "
            f"expected all {len(full)} untouched for {window:.0f}s"
        )
        if time.monotonic() > deadline:
            break
        time.sleep(2.0)

    untag_at_limit("after the refusal")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
