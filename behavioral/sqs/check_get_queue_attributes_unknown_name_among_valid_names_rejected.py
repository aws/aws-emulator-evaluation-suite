"""get-queue-attributes-unknown-name-among-valid-names-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-queue-attributes-unknown-name-among-valid-names-rejected"
GROUP = "queue-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_KNOWN = ["VisibilityTimeout", "DelaySeconds", "QueueArn"]
_UNKNOWN = "MessageCount"


def _rejection(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {got!r}")


def _delete_queue(sqs, url):
    """DeleteQueue that treats only a queue already gone as done."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One unknown name in an otherwise valid AttributeNames list refuses the whole
    GetQueueAttributes call, naming that entry; without it the same list returns each value.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-gqa-mixed-"),
        Attributes={"VisibilityTimeout": "41", "DelaySeconds": "3"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _delete_queue(sqs, u))

    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=_KNOWN)["Attributes"]
    assert sorted(attrs) == sorted(_KNOWN), f"the valid list returned keys {sorted(attrs)!r}"
    assert (attrs["VisibilityTimeout"], attrs["DelaySeconds"]) == ("41", "3"), (
        f"the valid list returned VisibilityTimeout={attrs['VisibilityTimeout']!r}, "
        f"DelaySeconds={attrs['DelaySeconds']!r}"
    )

    for position in (0, len(_KNOWN)):
        names = list(_KNOWN)
        names.insert(position, _UNKNOWN)
        got = _rejection(lambda n=names: sqs.get_queue_attributes(QueueUrl=url, AttributeNames=n))
        assert got == ("InvalidAttributeName", f"Unknown Attribute {_UNKNOWN}."), (
            f"AttributeNames {names!r} was answered with {got!r}"
        )

    again = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=_KNOWN)["Attributes"]
    assert again == attrs, f"the valid list answered {again!r} after the refusals, not {attrs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
