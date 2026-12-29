"""fifo-queue-attribute-non-boolean-value-rejected-and-creates-nothing."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-attribute-non-boolean-value-rejected-and-creates-nothing"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_MISSING = (_GONE, "The specified queue does not exist.")
# A value other than true leaves the queue standard, so the ".fifo" name breaks the standard rule.
_STANDARD_NAME_RULE = (
    "InvalidParameterValue",
    "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length",
)


def _drop_by_name(sqs, name):
    """Delete the queue called ``name`` if it exists; a refusal other than not-found raises."""
    try:
        url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQueue reads FifoQueue=yes as not FIFO, so a .fifo name is refused under the standard
    queue naming rule and nothing is created; the same name with FifoQueue=true makes a FIFO queue.
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_CreateQueue.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fqbool-") + ".fifo"
    # Registered before the refused call, so a target that wrongly accepts it leaks nothing.
    ctx.on_cleanup(lambda n=name: _drop_by_name(sqs, n))

    got = _refusal(lambda: sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "yes"}, tags={"sim2real": CHECK}))
    assert got == _STANDARD_NAME_RULE, f"FifoQueue=yes gave {got!r}"
    after = _refusal(lambda: sqs.get_queue_url(QueueName=name))
    assert after == _MISSING, f"after the refused create, GetQueueUrl gave {after!r}"

    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not the account and queue name path"
    )
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["FifoQueue"])["Attributes"]
    assert attrs == {"FifoQueue": "true"}, f"the control queue reports {attrs!r}"
    assert sqs.get_queue_url(QueueName=name)["QueueUrl"] == url, "GetQueueUrl missed the control queue"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
