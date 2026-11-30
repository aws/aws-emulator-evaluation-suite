"""list-channel-flows-malformed-app-instance-arn-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-flows-malformed-app-instance-arn-rejected"
GROUP = "channel-flows"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served from us-east-1 and eu-central-1 only.
_REGION = "us-east-1"
# Matches the modelled ARN pattern, so it reaches the service, but names no Chime resource type.
_MALFORMED = "arn:aws:chime:x:y:z"
_BAD_APP_INSTANCE = "An invalid App Instance ARN was supplied for the input parameter."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message, status)`` of the error ``call()`` raises; a success raises instead."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListChannelFlows answers an AppInstanceArn that is no AppInstance ARN with a 400
    BadRequestException and its exact message, while the same call on a fresh AppInstance of
    the caller's succeeds and lists no flows.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-flows-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app),
                             "NotFoundException"))

    flows = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_flows(AppInstanceArn=app, MaxResults=50, **extra)
        flows.extend(page["ChannelFlows"])
        token = page.get("NextToken")
        if not token:
            break
    assert flows == [], f"a new AppInstance lists {len(flows)} channel flow(s), expected none"

    got = _refusal(lambda: messaging.list_channel_flows(AppInstanceArn=_MALFORMED))
    assert got == ("BadRequestException", _BAD_APP_INSTANCE, 400), (
        f"ListChannelFlows on a malformed AppInstanceArn answered {got!r}, expected "
        f"('BadRequestException', {_BAD_APP_INSTANCE!r}, 400)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
