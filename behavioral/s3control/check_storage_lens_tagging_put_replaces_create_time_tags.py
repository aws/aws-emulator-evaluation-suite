"""storage-lens-tagging-put-replaces-create-time-tags."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-lens-tagging-put-replaces-create-time-tags"
GROUP = "relation"
SERVICES = ["s3control"]


def _lens_teardown(s3c, account: str, config_id: str):
    """Delete the dashboard; only its own not-found code means it is already gone."""

    def undo() -> None:
        try:
            s3c.delete_storage_lens_configuration(ConfigId=config_id, AccountId=account)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchConfiguration":
                raise

    return undo


def _tag_map(s3c, account: str, config_id: str) -> dict:
    listed = s3c.get_storage_lens_configuration_tagging(ConfigId=config_id, AccountId=account)
    return {t["Key"]: t["Value"] for t in listed["Tags"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutStorageLensConfigurationTagging with fresh keys leaves exactly the put set on the
    dashboard: the tag given at create is replaced, and the dashboard settings are untouched.
    """
    s3c = ctx.client("s3control")
    account = ctx.account
    config_id = re.sub(r"[^A-Za-z0-9_-]", "-", ctx.unique_name("sim2real-lens-retag-"))[:64]
    settings = {
        "Id": config_id,
        "AccountLevel": {"BucketLevel": {}},
        "IsEnabled": False,
    }

    s3c.put_storage_lens_configuration(
        ConfigId=config_id,
        AccountId=account,
        StorageLensConfiguration=settings,
        Tags=[{"Key": "sim2real", "Value": "created-with"}],
    )
    ctx.on_cleanup(_lens_teardown(s3c, account, config_id))

    at_create = _tag_map(s3c, account, config_id)
    assert at_create == {"sim2real": "created-with"}, (
        f"the tag given with the dashboard read back as {at_create!r}"
    )

    fresh = {"cost-centre": "lens-4471", "team": "storage analytics", "stage": "v2:beta"}
    s3c.put_storage_lens_configuration_tagging(
        ConfigId=config_id,
        AccountId=account,
        Tags=[{"Key": k, "Value": v} for k, v in fresh.items()],
    )

    after = _tag_map(s3c, account, config_id)
    missing = {k: v for k, v in fresh.items() if after.get(k) != v}
    assert not missing, f"tags put with their values did not read back: {missing!r} vs {after!r}"
    assert after == fresh, (
        f"after the put the dashboard carries {after!r}; the put set {fresh!r} replaces "
        "the tag given at create"
    )

    stored = s3c.get_storage_lens_configuration(ConfigId=config_id, AccountId=account)[
        "StorageLensConfiguration"
    ]
    assert stored["Id"] == config_id and stored["IsEnabled"] is False, (
        f"retagging changed the dashboard settings: Id {stored['Id']!r}, "
        f"IsEnabled {stored['IsEnabled']!r}"
    )
    assert stored["AccountLevel"] == settings["AccountLevel"], (
        f"retagging changed AccountLevel to {stored['AccountLevel']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
