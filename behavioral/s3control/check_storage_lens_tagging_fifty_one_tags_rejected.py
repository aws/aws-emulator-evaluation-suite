"""storage-lens-tagging-fifty-one-tags-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-lens-tagging-fifty-one-tags-rejected"
GROUP = "validation"
SERVICES = ["s3control"]

_LIMIT = 50
_INVALID_TAGS = (
    "The request contains too many tags or invalid tag key/value. Valid characters are "
    "[a-zA-Z+-=._:/]. Tag key can be up to 128 characters. Tag value can be up to 256 characters."
)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _lens_teardown(s3c, account: str, config_id: str):
    """Delete the dashboard; only its own not-found code means it is already gone."""

    def undo() -> None:
        try:
            s3c.delete_storage_lens_configuration(ConfigId=config_id, AccountId=account)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchConfiguration":
                raise

    return undo


def _tag_set(count: int, label: str) -> list:
    return [{"Key": f"{label}-{i:02d}", "Value": f"v{i}"} for i in range(count)]


def _tag_map(s3c, account: str, config_id: str) -> dict:
    listed = s3c.get_storage_lens_configuration_tagging(ConfigId=config_id, AccountId=account)
    return {t["Key"]: t["Value"] for t in listed["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dashboard takes at most 50 tags: a put of 50 is stored whole, a put of 51 is refused
    with InvalidTags and none of its 51 tags is stored, and the same 50 can be put again.
    """
    s3c = ctx.client("s3control")
    account = ctx.account
    config_id = re.sub(r"[^A-Za-z0-9_-]", "-", ctx.unique_name("sim2real-lens-cap-"))[:64]

    s3c.put_storage_lens_configuration(
        ConfigId=config_id,
        AccountId=account,
        StorageLensConfiguration={
            "Id": config_id,
            "AccountLevel": {"BucketLevel": {}},
            "IsEnabled": False,
        },
        Tags=[{"Key": "sim2real", "Value": "tag-cap"}],
    )
    ctx.on_cleanup(_lens_teardown(s3c, account, config_id))

    at_limit = _tag_set(_LIMIT, "fit")
    s3c.put_storage_lens_configuration_tagging(
        ConfigId=config_id, AccountId=account, Tags=at_limit
    )
    want = {t["Key"]: t["Value"] for t in at_limit}
    stored = _tag_map(s3c, account, config_id)
    assert stored == want, (
        f"a put of {_LIMIT} tags read back as {len(stored)} tags; differing keys "
        f"{sorted(set(stored) ^ set(want))!r}"
    )

    over = _tag_set(_LIMIT + 1, "over")
    got = _refusal(
        lambda: s3c.put_storage_lens_configuration_tagging(
            ConfigId=config_id, AccountId=account, Tags=over
        )
    )
    assert got == ("InvalidTags", _INVALID_TAGS), (
        f"a put of {_LIMIT + 1} tags was refused with {got!r}"
    )

    # The refused put stores none of its own tags; the dashboard holds either the 50 it had
    # or none, on each of three reads.
    reads = [_tag_map(s3c, account, config_id) for _ in range(3)]
    assert all(r in (want, {}) for r in reads), (
        f"after the refused put of {_LIMIT + 1} tags the dashboard read back tag counts "
        f"{[len(r) for r in reads]!r} with keys from the refused put "
        f"{sorted({k for r in reads for k in r if k.startswith('over-')})[:3]!r}"
    )

    s3c.put_storage_lens_configuration_tagging(
        ConfigId=config_id, AccountId=account, Tags=at_limit
    )
    restored = _tag_map(s3c, account, config_id)
    assert restored == want, (
        f"a second put of the same {_LIMIT} tags read back as {len(restored)} tags"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
