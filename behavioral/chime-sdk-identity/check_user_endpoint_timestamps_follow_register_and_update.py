"""user-endpoint-timestamps-follow-register-and-update."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-endpoint-timestamps-follow-register-and-update"
GROUP = "representation"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only in us-east-1 and eu-central-1, so the check pins
# us-east-1 for every target, and the Pinpoint app the endpoint names lives there too.
_API_REGION = "us-east-1"
# Allowance for the difference between this runner's clock and the service's.
_CLOCK_SKEW_S = 60.0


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


def _describe(chime, raw: list, user_arn: str, endpoint_id: str):
    """The parsed endpoint and the JSON body it was parsed from."""
    raw.clear()
    parsed = chime.describe_app_instance_user_endpoint(
        AppInstanceUserArn=user_arn, EndpointId=endpoint_id
    )["AppInstanceUserEndpoint"]
    assert len(raw) == 1, f"expected one captured response body, got {len(raw)}"
    return parsed, json.loads(raw[0])["AppInstanceUserEndpoint"]


def _assert_epoch_seconds(value, field: str, start: float, end: float) -> None:
    """``value`` is a JSON number of epoch seconds, at most millisecond precision, set in [start, end]."""
    assert isinstance(value, (int, float)) and not isinstance(value, bool), (
        f"{field} is sent as {type(value).__name__} {value!r}, not an epoch number"
    )
    assert start - _CLOCK_SKEW_S <= value <= end + _CLOCK_SKEW_S, (
        f"{field} {value!r} read as epoch seconds is not the moment of the call "
        f"({start:.3f}-{end:.3f}, allowing {_CLOCK_SKEW_S} s of clock skew)"
    )
    millis = value * 1000
    assert abs(millis - round(millis)) < 1e-3, f"{field} {value!r} is finer than milliseconds"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An endpoint's CreatedTimestamp and LastUpdatedTimestamp are epoch seconds to the
    millisecond, both at its registration; an update moves LastUpdatedTimestamp to the update
    and leaves CreatedTimestamp unchanged.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_identity-chime_DescribeAppInstanceUserEndpoint.html
    """
    chime = ctx.client("chime-sdk-identity", region=_API_REGION)
    pinpoint = ctx.client("pinpoint", region=_API_REGION)
    raw: list = []
    chime.meta.events.register(
        "after-call.chime-sdk-identity.DescribeAppInstanceUserEndpoint",
        lambda http_response, **_: raw.append(http_response.content),
    )

    app = pinpoint.create_app(
        CreateApplicationRequest={
            "Name": ctx.unique_name("sim2real-chime-push-"),
            "tags": {"sim2real": CHECK},
        }
    )["ApplicationResponse"]
    ctx.on_cleanup(_teardown(lambda i=app["Id"]: pinpoint.delete_app(ApplicationId=i),
                             "NotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{32}", app["Id"]), (
        f"the Pinpoint app Id is {len(app['Id'])} characters, not 32 lowercase hex digits"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:mobiletargeting:{_API_REGION}:{ctx.account}:apps/{app['Id']}", app["Arn"]
    ), "the Pinpoint app ARN does not name its own partition, Region, account and id"

    instance = chime.create_app_instance(
        Name=ctx.unique_name("sim2real-chime-stamps-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=instance: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:chime:{_API_REGION}:{ctx.account}:app-instance/[0-9a-f-]{{36}}", instance
    ), "the AppInstanceArn does not name its partition, Region, account and a 36-character id"
    user = chime.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId="device-owner",
        Name="device owner",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda u=user: chime.delete_app_instance_user(AppInstanceUserArn=u),
                             "NotFoundException"))
    assert user == f"{instance}/user/device-owner", (
        "the AppInstanceUserArn is not the AppInstance ARN followed by /user/device-owner"
    )

    registered_from = time.time()
    endpoint_id = chime.register_app_instance_user_endpoint(
        AppInstanceUserArn=user,
        Name="handset",
        Type="GCM",
        ResourceArn=app["Arn"],
        EndpointAttributes={"DeviceToken": uuid.uuid4().hex},
        AllowMessages="ALL",
        ClientRequestToken=uuid.uuid4().hex,
    )["EndpointId"]
    ctx.on_cleanup(_teardown(
        lambda e=endpoint_id: chime.deregister_app_instance_user_endpoint(
            AppInstanceUserArn=user, EndpointId=e),
        "NotFoundException"))
    registered_to = time.time()
    assert re.fullmatch(r"[0-9a-f-]{1,64}", endpoint_id), (
        f"EndpointId of length {len(endpoint_id)} is not 1-64 lowercase hex digits and hyphens"
    )

    before, before_raw = _describe(chime, raw, user, endpoint_id)
    for field in ("CreatedTimestamp", "LastUpdatedTimestamp"):
        _assert_epoch_seconds(before_raw.get(field), field, registered_from, registered_to)
    assert before["CreatedTimestamp"] == before["LastUpdatedTimestamp"], (
        f"a fresh endpoint has CreatedTimestamp {before['CreatedTimestamp']!r} but "
        f"LastUpdatedTimestamp {before['LastUpdatedTimestamp']!r}"
    )
    assert before["AllowMessages"] == "ALL", f"AllowMessages is {before['AllowMessages']!r}"

    updated_from = time.time()
    chime.update_app_instance_user_endpoint(
        AppInstanceUserArn=user, EndpointId=endpoint_id, Name="handset-muted", AllowMessages="NONE"
    )
    updated_to = time.time()

    left = ctx.time_left()
    deadline = time.monotonic() + max(10.0, min(60.0, (900.0 if left is None else left) - 120.0))
    while True:  # the update may reach reads a moment after it returns
        after, after_raw = _describe(chime, raw, user, endpoint_id)
        if after["Name"] == "handset-muted" or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert (after["Name"], after["AllowMessages"]) == ("handset-muted", "NONE"), (
        f"the update did not persist: {(after['Name'], after['AllowMessages'])!r}"
    )
    assert after_raw.get("CreatedTimestamp") == before_raw["CreatedTimestamp"], (
        f"an update moved CreatedTimestamp from {before_raw['CreatedTimestamp']!r} "
        f"to {after_raw.get('CreatedTimestamp')!r}"
    )
    _assert_epoch_seconds(after_raw.get("LastUpdatedTimestamp"), "LastUpdatedTimestamp",
                          updated_from, updated_to)
    assert after["LastUpdatedTimestamp"] > before["LastUpdatedTimestamp"], (
        f"LastUpdatedTimestamp did not advance on update: {before['LastUpdatedTimestamp']!r} "
        f"then {after['LastUpdatedTimestamp']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
