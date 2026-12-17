"""deleted-queue-name-is-accepted-again-as-a-new-queue-after-its-60-second-window."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-queue-name-is-accepted-again-as-a-new-queue-after-its-60-second-window"
GROUP = 'lifecycle'
SERVICES = ['sqs']

_TAGS = {"sim2real": "deleted-queue-name-is-accepted-again-after-its-window"}
CODE_RECENT = "AWS.SimpleQueueService.QueueDeletedRecently"
MSG_RECENT = ("You must wait 60 seconds after deleting a queue before you can create another "
              "with the same name.")
CODE_MISSING = "AWS.SimpleQueueService.NonExistentQueue"
MSG_MISSING = "The specified queue does not exist."
# The documented window is 60 s; the recreate poll gives it generous headroom so a slow window is
# never graded as a failure. Only "refused right after the delete" and "eventually accepted" are
# asserted, never how long the refusal lasted.
_RECREATE_DEADLINE_S = 180


def _err(fn):
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        e = exc.response.get("Error", {})
        return e.get("Code"), e.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


# timing:real-time — retention: 60 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_CreateQueue.html
@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """Right after DeleteQueue, CreateQueue with the same name is refused with QueueDeletedRecently;
    once the 60-second window passes the name is accepted again and comes back as a new queue
    with default attributes, not the deleted one."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-qdr-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "45"}, tags=_TAGS)["QueueUrl"]
    deleted = []

    def _delete_original():
        if not deleted:
            sqs.delete_queue(QueueUrl=url)

    ctx.on_cleanup(_delete_original)
    sqs.delete_queue(QueueUrl=url)
    deleted.append(True)

    code, msg = _err(lambda: sqs.create_queue(QueueName=name, tags=_TAGS))
    assert code == CODE_RECENT, f"recreating a just-deleted name gave code {code!r}"
    assert msg == MSG_RECENT, f"recreating a just-deleted name gave message {msg!r}"

    code, msg = _err(lambda: sqs.get_queue_url(QueueName=name))
    assert (code, msg) == (CODE_MISSING, MSG_MISSING), (
        f"the refused recreate left something resolvable: GetQueueUrl gave {(code, msg)!r}"
    )

    # Positive control: the refusal is about the deleted name, not CreateQueue in general.
    other = ctx.unique_name("sim2real-behav-qdr-other-")
    other_url = sqs.create_queue(QueueName=other, tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=other_url))
    assert sqs.get_queue_url(QueueName=other)["QueueUrl"] == other_url, (
        "positive control: a fresh name was not resolvable after CreateQueue"
    )

    deadline = time.monotonic() + _RECREATE_DEADLINE_S
    new_url = None
    last = None
    while time.monotonic() < deadline:
        try:
            new_url = sqs.create_queue(QueueName=name, tags=_TAGS)["QueueUrl"]
            break
        except ClientError as exc:
            last = exc.response.get("Error", {}).get("Code")
            assert last == CODE_RECENT, (
                f"while waiting out the window, CreateQueue failed with {last!r} instead of "
                f"{CODE_RECENT!r}"
            )
            time.sleep(5)
    assert new_url is not None, (
        f"the deleted name was still refused {_RECREATE_DEADLINE_S}s after the delete "
        f"(last code {last!r}); the documented window is 60s"
    )
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=new_url))

    vt = sqs.get_queue_attributes(
        QueueUrl=new_url, AttributeNames=["VisibilityTimeout"])["Attributes"]["VisibilityTimeout"]
    assert vt == "30", (
        f"the recreated queue reports VisibilityTimeout={vt!r}; a new queue created without "
        f"attributes must have the default '30', not the deleted queue's '45'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
