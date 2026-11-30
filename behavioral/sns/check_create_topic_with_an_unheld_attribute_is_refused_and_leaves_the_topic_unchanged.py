"""create-topic-with-an-unheld-attribute-is-refused-and-leaves-the-topic-unchanged."""
from __future__ import annotations


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-topic-with-an-unheld-attribute-is-refused-and-leaves-the-topic-unchanged"
GROUP = "topic-lifecycle"
SERVICES = ['sns']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTopic on an existing name with a DisplayName the topic does not hold is refused as
    different attributes, and the topic keeps its empty DisplayName.
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-sns-unheld-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))

    again = sns.create_topic(Name=name)["TopicArn"]
    assert again == arn, f"an identical CreateTopic returned {again!r}, expected {arn!r}"
    code, message = _error(lambda: sns.create_topic(Name=name, Attributes={"DisplayName": "set-by-create"}))
    assert (code, message) == ("InvalidParameter",
                               "Invalid parameter: Attributes Reason: Topic already exists with different attributes"), (
        f"CreateTopic with an attribute the topic does not hold gave {code!r} {message!r}")
    display = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("DisplayName")
    assert display == "", f"the refused CreateTopic changed DisplayName to {display!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
