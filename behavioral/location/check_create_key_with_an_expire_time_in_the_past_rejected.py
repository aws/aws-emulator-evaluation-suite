"""create-key-with-an-expire-time-in-the-past-rejected."""
from __future__ import annotations
import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-with-an-expire-time-in-the-past-rejected"
GROUP = "api-keys"
SERVICES = ["location"]


def _force_delete(loc, name: str):
    """Delete an API key whatever its expiry; an already-deleted key is fine."""
    def undo() -> None:
        try:
            loc.delete_key(KeyName=name, ForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _restrictions(ctx, *actions: str) -> dict:
    return {
        "AllowActions": list(actions),
        "AllowResources": [f"arn:aws:geo-maps:{ctx.region}::provider/default"],
    }


def _refusal(call) -> dict:
    """The error response of a call that must be refused."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the call was accepted: {answered!r}")


def _assert_absent(loc, name: str) -> None:
    """DescribeKey reports the key as never created."""
    response = _refusal(lambda: loc.describe_key(KeyName=name))
    assert (response["Error"]["Code"], response["Error"]["Message"]) == (
        "ResourceNotFoundException", f"Api key not found: {name}."
    ), f"the refused key was described as {response['Error']!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKey with an ExpireTime a day in the past is refused on that field and creates no
    key, while the same call a day ahead is accepted.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_geotags_CreateKey.html
    """
    loc = ctx.client("location")
    control = ctx.unique_name("sim2real-behav-location-key-")
    ahead = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
    loc.create_key(KeyName=control, Restrictions=_restrictions(ctx, "geo-maps:GetTile"), ExpireTime=ahead)
    ctx.on_cleanup(_force_delete(loc, control))

    name = ctx.unique_name("sim2real-behav-location-key-")
    ctx.on_cleanup(_force_delete(loc, name))
    past = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
    response = _refusal(lambda: loc.create_key(
        KeyName=name, Restrictions=_restrictions(ctx, "geo-maps:GetTile"), ExpireTime=past))
    message = "'ExpireTime' must not be in the past."
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 400, (
        f"status {response['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert (response["Error"]["Code"], response["Error"]["Message"]) == ("ValidationException", message), (
        f"refused as {response['Error']!r}"
    )
    assert response.get("Reason") == "FieldValidationFailed", f"reason {response.get('Reason')!r}"
    assert response.get("FieldList") == [{"Name": "ExpireTime", "Message": message}], (
        f"field list {response.get('FieldList')!r}"
    )
    _assert_absent(loc, name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
