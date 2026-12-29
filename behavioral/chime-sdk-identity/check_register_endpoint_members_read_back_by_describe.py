"""register-endpoint-members-read-back-by-describe."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-endpoint-members-read-back-by-describe"
GROUP = "representation"
SERVICES = ["chime-sdk-identity"]

# The service is published only in us-east-1 and eu-central-1, so the check is pinned to one of them.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _endpoints(chime, user_arn: str) -> list[dict]:
    out, token = [], None
    while True:
        page = chime.list_app_instance_user_endpoints(
            AppInstanceUserArn=user_arn, **({"NextToken": token} if token else {})
        )
        out.extend(page["AppInstanceUserEndpoints"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member RegisterAppInstanceUserEndpoint sets (name, type, resource, both device
    tokens, message opt-in) is returned unchanged by DescribeAppInstanceUserEndpoint, and the
    list summary returns the user, name, type and message opt-in unchanged.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_RegisterAppInstanceUserEndpoint.html
    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/register-endpoint.html
    """
    chime = ctx.client("chime-sdk-identity", region=_REGION)
    pinpoint = ctx.client("pinpoint", region=_REGION)
    marker = [{"Key": "sim2real", "Value": CHECK}]

    project = pinpoint.create_app(
        CreateApplicationRequest={
            "Name": ctx.unique_name("sim2real-push-proj-"),
            "tags": {"sim2real": CHECK},
        }
    )["ApplicationResponse"]
    ctx.on_cleanup(
        _teardown(lambda pid=project["Id"]: pinpoint.delete_app(ApplicationId=pid), "NotFoundException")
    )
    project_arn = project["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:mobiletargeting:{_REGION}:{ctx.account}:apps/{re.escape(project['Id'])}", project_arn
    ), f"project ARN has an unexpected shape: {project_arn!r}"

    instance_arn = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-ep-inst-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=marker,
    )["AppInstanceArn"]
    ctx.on_cleanup(
        _teardown(lambda a=instance_arn: chime.delete_app_instance(AppInstanceArn=a), "NotFoundException")
    )

    user_id = ctx.unique_name("device-owner-")
    user_arn = chime.create_app_instance_user(
        AppInstanceArn=instance_arn,
        AppInstanceUserId=user_id,
        Name="device owner",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=marker,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(
        _teardown(lambda a=user_arn: chime.delete_app_instance_user(AppInstanceUserArn=a), "NotFoundException")
    )
    assert user_arn == f"{instance_arn}/user/{user_id}", (
        f"user ARN {user_arn!r} is not the instance ARN followed by /user/{user_id}"
    )

    endpoint_name = "tablet in the kitchen"
    attributes = {"DeviceToken": "a1b2c3d4e5f60718293a4b5c6d7e8f90", "VoipDeviceToken": "f0e1d2c3b4a5968778695a4b3c2d1e0f"}
    registered = chime.register_app_instance_user_endpoint(
        AppInstanceUserArn=user_arn,
        Name=endpoint_name,
        Type="APNS_SANDBOX",
        ResourceArn=project_arn,
        EndpointAttributes=attributes,
        ClientRequestToken=uuid.uuid4().hex,
        AllowMessages="NONE",
    )
    endpoint_id = registered["EndpointId"]
    ctx.on_cleanup(
        _teardown(
            lambda e=endpoint_id: chime.deregister_app_instance_user_endpoint(
                AppInstanceUserArn=user_arn, EndpointId=e
            ),
            "NotFoundException",
        )
    )
    assert isinstance(endpoint_id, str) and 0 < len(endpoint_id) <= 64, (
        f"EndpointId is not a non-empty string of at most 64 characters: {endpoint_id!r}"
    )
    assert registered["AppInstanceUserArn"] == user_arn, (
        f"register answered AppInstanceUserArn {registered['AppInstanceUserArn']!r}, expected {user_arn!r}"
    )

    expected = {
        "AppInstanceUserArn": user_arn,
        "EndpointId": endpoint_id,
        "Name": endpoint_name,
        "Type": "APNS_SANDBOX",
        "ResourceArn": project_arn,
        "EndpointAttributes": attributes,
        "AllowMessages": "NONE",
    }
    # A new endpoint may take a moment to reach the describe: wait until it reads back as sent.
    deadline = time.monotonic() + 60.0
    while True:
        got = chime.describe_app_instance_user_endpoint(
            AppInstanceUserArn=user_arn, EndpointId=endpoint_id
        )["AppInstanceUserEndpoint"]
        mismatched = {k: (v, got.get(k)) for k, v in expected.items() if got.get(k) != v}
        if not mismatched or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert not mismatched, f"describe differs from what was registered (expected, got): {mismatched!r}"

    # A new endpoint may take a moment to reach the list: wait until it appears.
    while True:
        listed = _endpoints(chime, user_arn)
        mine = [e for e in listed if e["EndpointId"] == endpoint_id]
        if mine or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert len(mine) == 1, f"expected the endpoint once in the user's list, got {listed!r}"
    summary = {k: mine[0].get(k) for k in ("AppInstanceUserArn", "Name", "Type", "AllowMessages")}
    assert summary == {
        "AppInstanceUserArn": user_arn,
        "Name": endpoint_name,
        "Type": "APNS_SANDBOX",
        "AllowMessages": "NONE",
    }, f"the list summary differs from what was registered: {summary!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
