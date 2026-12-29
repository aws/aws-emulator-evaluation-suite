"""create-key-with-a-taken-name-rejected-and-the-first-key-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-with-a-taken-name-rejected-and-the-first-key-kept"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateKey with an existing key's name is refused as a conflict naming the key,
    and the first key keeps its value and restrictions.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_geotags_CreateKey.html
    """
    loc = ctx.client("location")
    name = ctx.unique_name("sim2real-behav-location-key-")
    first = _restrictions(ctx, "geo-maps:GetTile")
    created = loc.create_key(KeyName=name, Restrictions=first, NoExpiry=True)
    ctx.on_cleanup(_force_delete(loc, name))

    response = _refusal(lambda: loc.create_key(
        KeyName=name, Restrictions=_restrictions(ctx, "geo-maps:GetStaticMap"), NoExpiry=True))
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 409, (
        f"status {response['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert (response["Error"]["Code"], response["Error"]["Message"]) == (
        "ConflictException", f"Api key already exists: {name}."
    ), f"refused as {response['Error']!r}"
    described = loc.describe_key(KeyName=name)
    assert described["Key"] == created["Key"], "the refused CreateKey replaced the key value"
    assert described["Restrictions"] == first, (
        f"the refused CreateKey changed the restrictions to {described['Restrictions']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
