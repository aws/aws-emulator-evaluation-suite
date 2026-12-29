"""update-key-replaces-restrictions-and-description-and-sets-an-expiry."""
from __future__ import annotations
import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-key-replaces-restrictions-and-description-and-sets-an-expiry"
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


@tags("axis:happy-path", "cap:c1", "plane:control")
def run(ctx) -> None:
    """UpdateKey on an unused key replaces its restrictions and description, then sets an expiry;
    DescribeKey returns the new values, the same key value and a later UpdateTime each time.

    Reference: https://docs.aws.amazon.com/location/latest/APIReference/API_geotags_UpdateKey.html
    """
    loc = ctx.client("location")
    name = ctx.unique_name("sim2real-behav-location-key-")
    created = loc.create_key(KeyName=name, Restrictions=_restrictions(ctx, "geo-maps:GetTile"),
                             NoExpiry=True, Description="before")
    ctx.on_cleanup(_force_delete(loc, name))

    narrowed = _restrictions(ctx, "geo-maps:GetStaticMap")
    updated = loc.update_key(KeyName=name, Description="after", Restrictions=narrowed)
    assert (updated["KeyName"], updated["KeyArn"]) == (name, created["KeyArn"]), (
        f"UpdateKey answered {updated['KeyName']!r} {updated['KeyArn']!r}, created {created['KeyArn']!r}"
    )
    described = loc.describe_key(KeyName=name)
    assert described["Restrictions"] == narrowed, (
        f"restrictions after UpdateKey: {described['Restrictions']!r}, sent {narrowed!r}"
    )
    assert described["Description"] == "after", f"description {described['Description']!r}"
    assert described["Key"] == created["Key"], "UpdateKey changed the key value"
    assert described["UpdateTime"] == updated["UpdateTime"] > created["CreateTime"], (
        f"UpdateTime {described['UpdateTime']!r}, UpdateKey said {updated['UpdateTime']!r}, "
        f"CreateTime {created['CreateTime']!r}"
    )
    assert "ExpireTime" not in described, f"a NoExpiry key gained ExpireTime {described!r}"

    now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)
    expires = now.replace(microsecond=(now.microsecond // 1000) * 1000)
    second = loc.update_key(KeyName=name, ExpireTime=expires)
    described = loc.describe_key(KeyName=name)
    assert described["ExpireTime"] == expires, (
        f"ExpireTime after UpdateKey {described.get('ExpireTime')!r}, sent {expires!r}"
    )
    assert described["UpdateTime"] == second["UpdateTime"] > updated["UpdateTime"], (
        f"UpdateTime {described['UpdateTime']!r} after the second UpdateKey {second['UpdateTime']!r}"
    )
    assert (described["Restrictions"], described["Description"]) == (narrowed, "after"), (
        f"setting only the expiry changed other fields: {described!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
