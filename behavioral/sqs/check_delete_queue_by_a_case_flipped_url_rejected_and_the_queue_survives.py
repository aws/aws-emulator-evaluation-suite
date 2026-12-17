"""delete-queue-by-a-case-flipped-url-rejected-and-the-queue-survives."""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-queue-by-a-case-flipped-url-rejected-and-the-queue-survives"
GROUP = "errors"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_GONE_MSG = "The specified queue does not exist."
_RECENT = "AWS.SimpleQueueService.QueueDeletedRecently"
_RECENT_MSG = ("You must wait 60 seconds after deleting a queue before you can create another "
               "with the same name.")


def _refusal(fn) -> tuple:
    """The (Code, Message) ``fn()`` raises; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _recreate(ctx, sqs, name: str) -> str:
    """CreateQueue for ``name``; a queue it does create is deleted at cleanup."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    return url


def _flip_name(url: str) -> str:
    """The same queue URL with only the queue-name path segment's letter case swapped."""
    parts = urlsplit(url)
    segments = parts.path.split("/")
    segments[-1] = segments[-1].swapcase()
    return urlunsplit(parts._replace(path="/".join(segments)))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Queue names are case-sensitive: DeleteQueue on a URL whose name differs only in case is
    refused NonExistentQueue and deletes nothing, while the exact URL deletes the queue, whose
    name CreateQueue then refuses QueueDeletedRecently.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteQueue.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-dqcase-") + "-Keep"
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))
    sqs.send_message(QueueUrl=url, MessageBody="still here")

    flipped = _flip_name(url)
    assert flipped != url and flipped.lower() == url.lower(), (
        f"the flipped URL must differ from the queue URL in case only; got {flipped!r}"
    )
    got = _refusal(lambda: sqs.delete_queue(QueueUrl=flipped))
    assert got == (_GONE, _GONE_MSG), f"DeleteQueue on the case-flipped URL answered {got!r}"

    # The refused delete left the queue and its message in place.
    resolved = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert resolved == url, f"GetQueueUrl after the refused delete gave {resolved!r}, not the queue"
    msgs = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=10).get("Messages", [])
    assert [m["Body"] for m in msgs] == ["still here"], (
        f"after the refused delete the queue held {[m['Body'] for m in msgs]!r}"
    )

    sqs.delete_queue(QueueUrl=url)
    # The exact delete took effect: the name is now held back from reuse for 60 seconds.
    reused = _refusal(lambda: _recreate(ctx, sqs, name))
    assert reused == (_RECENT, _RECENT_MSG), f"CreateQueue of the deleted name answered {reused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
