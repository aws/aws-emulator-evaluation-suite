"""register-endpoint-allow-messages-outside-enum-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-endpoint-allow-messages-outside-enum-rejected"
GROUP = "request-validation"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only from a few Regions, us-east-1 among them; the
# endpoint's Pinpoint project lives beside it.
_SERVICE_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal_of(fn) -> tuple[str, str]:
    """What ``fn`` was refused with, as ``(code, message)``; its success fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was meant to be refused and was accepted: {reply!r}")


def _endpoint_ids(chime, user_arn: str, deadline: float) -> list[str]:
    """Ids of every endpoint registered for ``user_arn``, all pages."""
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"AppInstanceUserArn": user_arn, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = chime.list_app_instance_user_endpoints(**kwargs)
        ids.extend(e["EndpointId"] for e in page["AppInstanceUserEndpoints"])
        token = page.get("NextToken")
        if not token:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError("ListAppInstanceUserEndpoints was still paging at the deadline")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterAppInstanceUserEndpoint takes AllowMessages NONE and refuses a value outside ALL and
    NONE with ValidationException, registering no second endpoint for the user.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_RegisterAppInstanceUserEndpoint.html
    """
    chime = ctx.client("chime-sdk-identity", region=_SERVICE_REGION)
    pinpoint = ctx.client("pinpoint", region=_SERVICE_REGION)
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(30.0, left - 60.0)

    instance_arn = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-epenum-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=instance_arn: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))

    user_arn = chime.create_app_instance_user(
        AppInstanceArn=instance_arn,
        AppInstanceUserId=ctx.unique_name("device-owner-"),
        Name="Jane Doe",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda u=user_arn: chime.delete_app_instance_user(AppInstanceUserArn=u),
                             "NotFoundException"))

    project = pinpoint.create_app(CreateApplicationRequest={
        "Name": ctx.unique_name("sim2real-epenum-pp-"),
        "tags": {"sim2real": CHECK},
    })["ApplicationResponse"]
    ctx.on_cleanup(_teardown(lambda p=project["Id"]: pinpoint.delete_app(ApplicationId=p),
                             "NotFoundException"))
    assert project["Arn"] == (
        f"arn:aws:mobiletargeting:{_SERVICE_REGION}:{ctx.account}:apps/{project['Id']}"
    ), f"the Pinpoint project ARN has an unexpected shape: {project['Arn']!r}"

    # A made-up device token, and AllowMessages NONE: nothing is ever pushed to it.
    def register(allow: str, label: str) -> dict:
        return chime.register_app_instance_user_endpoint(
            AppInstanceUserArn=user_arn,
            Name=label,
            Type="GCM",
            ResourceArn=project["Arn"],
            EndpointAttributes={"DeviceToken": ctx.unique_name("device-token-")},
            AllowMessages=allow,
            ClientRequestToken=uuid.uuid4().hex,
        )

    kept = register("NONE", "kept")["EndpointId"]
    ctx.on_cleanup(_teardown(
        lambda e=kept: chime.deregister_app_instance_user_endpoint(
            AppInstanceUserArn=user_arn, EndpointId=e),
        "NotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{64}", kept), (
        f"the accepted registration returned EndpointId {kept!r}"
    )

    shown = chime.describe_app_instance_user_endpoint(
        AppInstanceUserArn=user_arn, EndpointId=kept)["AppInstanceUserEndpoint"]
    identity = {k: shown.get(k) for k in ("EndpointId", "AppInstanceUserArn", "Type", "Name",
                                          "ResourceArn")}
    assert identity == {
        "EndpointId": kept, "AppInstanceUserArn": user_arn, "Type": "GCM", "Name": "kept",
        "ResourceArn": project["Arn"],
    }, f"the described endpoint does not match its registration: {identity!r}"
    assert shown.get("AllowMessages") == "NONE", (
        f"the endpoint registered with AllowMessages NONE holds {shown.get('AllowMessages')!r}"
    )

    code, message = _refusal_of(lambda: register("SOME", "refused"))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value 'SOME' at 'allowMessages' failed to satisfy "
        "constraint: Member must satisfy enum value set: [ALL, NONE]",
    ), f"AllowMessages SOME was refused with {code!r}: {message!r}"

    while True:
        ids = _endpoint_ids(chime, user_arn, deadline)
        if kept in ids:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted endpoint never listed; {len(ids)} listed")
        time.sleep(2)
    assert ids == [kept], f"the user lists {len(ids)} endpoint(s), expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
