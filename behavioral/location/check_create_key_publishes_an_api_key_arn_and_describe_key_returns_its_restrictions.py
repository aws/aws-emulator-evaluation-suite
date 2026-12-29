"""create-key-publishes-an-api-key-arn-and-describe-key-returns-its-restrictions."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-publishes-an-api-key-arn-and-describe-key-returns-its-restrictions"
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


@tags("axis:happy-path", "cap:c1", "plane:control")
def run(ctx) -> None:
    """An API key is created under an `api-key/` ARN with a secret value, and DescribeKey returns
    that value, its name and the restrictions it was created with.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_geotags_CreateKey.html
    """
    loc = ctx.client("location")
    account = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name("sim2real-behav-location-key-")
    restrictions = {
        "AllowActions": ["geo-maps:GetStaticMap", "geo-maps:GetTile"],
        "AllowResources": [f"arn:aws:geo-maps:{ctx.region}::provider/default"],
    }
    created = loc.create_key(KeyName=name, Restrictions=restrictions, NoExpiry=True,
                             Description="sim2real api key")
    ctx.on_cleanup(_force_delete(loc, name))

    assert created["KeyName"] == name, f"CreateKey answered name {created['KeyName']!r}"
    expected_arn = f"arn:aws:geo:{ctx.region}:{account}:api-key/{name}"
    assert created["KeyArn"] == expected_arn, (
        f"CreateKey answered KeyArn {created['KeyArn']!r}, expected {expected_arn!r}"
    )
    assert isinstance(created["Key"], str) and created["Key"], (
        f"CreateKey answered no key value: {created!r}"
    )

    described = loc.describe_key(KeyName=name)
    assert described["Key"] == created["Key"], (
        "DescribeKey returned a different key value than CreateKey"
    )
    assert described["KeyArn"] == expected_arn, f"DescribeKey KeyArn {described['KeyArn']!r}"
    assert described["KeyName"] == name, f"DescribeKey KeyName {described['KeyName']!r}"
    assert described["Restrictions"] == restrictions, (
        f"DescribeKey restrictions {described['Restrictions']!r}, created with {restrictions!r}"
    )
    assert described.get("Description") == "sim2real api key", (
        f"DescribeKey description {described.get('Description')!r}"
    )
    assert described["CreateTime"] == created["CreateTime"], (
        f"DescribeKey CreateTime {described['CreateTime']!r}, CreateKey {created['CreateTime']!r}"
    )
    assert "ExpireTime" not in described, (
        f"a key created with NoExpiry described an ExpireTime {described['ExpireTime']!r}"
    )
    assert described["UpdateTime"] == described["CreateTime"], (
        f"a key never updated described UpdateTime {described['UpdateTime']!r}, "
        f"CreateTime {described['CreateTime']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
