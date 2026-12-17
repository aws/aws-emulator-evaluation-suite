"""list-resources-of-appstream-app-block-refused-as-unsupported."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-of-appstream-app-block-refused-as-unsupported"
GROUP = "unsupported-action"
SERVICES = ["cloudcontrol"]

APP_BLOCK = "AWS::AppStream::AppBlock"
APP_BLOCK_BUILDER = "AWS::AppStream::AppBlockBuilder"


def _refused(call) -> tuple:
    """(code, message, HTTP status) of the ClientError ``call`` raises; an answer fails."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::AppStream::AppBlock has no list handler, so ListResources of it is refused as an
    unsupported action, while its sibling AppBlockBuilder lists and its own read handler answers.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")

    # Positive control: the same request shape for a sibling type that has a list handler.
    listed = cc.list_resources(TypeName=APP_BLOCK_BUILDER)
    assert listed["TypeName"] == APP_BLOCK_BUILDER, (
        f"listing {APP_BLOCK_BUILDER} echoed TypeName {listed.get('TypeName')!r}"
    )
    assert isinstance(listed["ResourceDescriptions"], list), (
        f"listing {APP_BLOCK_BUILDER} returned ResourceDescriptions "
        f"{listed['ResourceDescriptions']!r}"
    )

    got = _refused(lambda: cc.list_resources(TypeName=APP_BLOCK))
    want = (
        "UnsupportedActionException",
        f"Resource type {APP_BLOCK} does not support LIST action",
        400,
    )
    assert got == want, f"listing {APP_BLOCK}: expected {want!r}, got {got!r}"

    # The type itself is registered: its read handler answers for an app block that does not exist.
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    absent = ctx.unique_name("sim2real-ccab-")
    arn = f"arn:{partition}:appstream:{ctx.region}:{ctx.account}:app-block/{absent}"
    code, message, status = _refused(lambda: cc.get_resource(TypeName=APP_BLOCK, Identifier=arn))
    assert (code, status) == ("ResourceNotFoundException", 400), (
        f"reading an absent {APP_BLOCK} gave {(code, status)!r}: {message!r}"
    )
    # The message ends with the handler request's token, which no API returns to the caller.
    head = (
        f"{APP_BLOCK} Handler returned status FAILED: Resource of type '{APP_BLOCK}' with "
        f"identifier '{arn}' was not found. (HandlerErrorCode: NotFound, RequestToken: "
    )
    assert message.startswith(head) and message.endswith(")"), (
        f"reading an absent {APP_BLOCK} gave message {message!r}"
    )
    token = message[len(head):-1]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", token), (
        f"the not-found message carries RequestToken {token!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
