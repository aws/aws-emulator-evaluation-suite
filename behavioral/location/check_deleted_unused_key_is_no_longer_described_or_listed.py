"""deleted-unused-key-is-no-longer-described-or-listed."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-unused-key-is-no-longer-described-or-listed"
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
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"DescribeKey status {response['ResponseMetadata']['HTTPStatusCode']}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteKey without ForceDelete removes a key that was never used; afterwards DescribeKey
    and UpdateKey refuse it as not found and ListKeys no longer lists it.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_geotags_DeleteKey.html
    """
    loc = ctx.client("location")
    name = ctx.unique_name("sim2real-behav-location-key-")
    loc.create_key(KeyName=name, Restrictions=_restrictions(ctx, "geo-maps:GetTile"), NoExpiry=True)
    ctx.on_cleanup(_force_delete(loc, name))

    def listed() -> list:
        names, token = [], None
        while True:
            page = loc.list_keys(**({"NextToken": token} if token else {}))
            names += [e["KeyName"] for e in page["Entries"]]
            token = page.get("NextToken")
            if not token:
                return names

    assert name in listed(), "ListKeys does not list the new key"
    loc.delete_key(KeyName=name)
    _assert_absent(loc, name)
    response = _refusal(lambda: loc.update_key(KeyName=name, Description="after delete"))
    assert (response["Error"]["Code"], response["Error"]["Message"]) == (
        "ResourceNotFoundException", f"Api key not found: {name}."
    ), f"UpdateKey of the deleted key was refused as {response['Error']!r}"
    assert response["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"status {response['ResponseMetadata']['HTTPStatusCode']}"
    )
    assert name not in listed(), "ListKeys still lists the deleted key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
