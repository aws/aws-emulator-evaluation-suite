"""create-key-reserved-tag-prefix-rejected-creates-no-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-reserved-tag-prefix-rejected-creates-no-key"
GROUP = "create-key-tags"
SERVICES = ["kms"]


def _schedule_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already-pending key counts only after a read shows it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _key_ids(kms) -> set:
    ids, marker = set(), None
    while True:
        page = kms.list_keys(Limit=1000, **({"Marker": marker} if marker else {}))
        ids.update(k["KeyId"] for k in page["Keys"])
        if not page.get("Truncated"):
            return ids
        marker = page["NextMarker"]


def _tag_map(kms, key_id: str) -> dict:
    out, marker = {}, None
    while True:
        page = kms.list_resource_tags(KeyId=key_id, **({"Marker": marker} if marker else {}))
        out.update({t["TagKey"]: t["TagValue"] for t in page["Tags"]})
        if not page.get("Truncated"):
            return out
        marker = page["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKey with a tag key under the reserved aws: prefix is refused with TagException and makes
    no key, while the same request with an unreserved neighbour key creates a key carrying that tag.

    Reference: https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html
    """
    kms = ctx.client("kms")
    refused_name = ctx.unique_name("sim2real-kms-awstag-")
    control_name = ctx.unique_name("sim2real-kms-awstagok-")

    known = _key_ids(kms)
    try:
        made = kms.create_key(
            Description=refused_name,
            Tags=[{"TagKey": "sim2real", "TagValue": refused_name},
                  {"TagKey": "aws:scope", "TagValue": "reserved"}],
        )["KeyMetadata"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda k=made["KeyId"]: _schedule_deletion(kms, k))
        raise AssertionError(f"CreateKey accepted a tag key under aws: and made key {made['KeyId']!r}")
    assert got == ("TagException", "Tags beginning with aws: are reserved"), (
        f"CreateKey with an aws: tag key gave {got!r}"
    )

    # Positive control: the unreserved neighbour of the refused tag key.
    meta = kms.create_key(
        Description=control_name,
        Tags=[{"TagKey": "sim2real", "TagValue": control_name},
              {"TagKey": "aws-scope", "TagValue": "reserved"}],
    )["KeyMetadata"]
    control_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=control_id: _schedule_deletion(kms, k))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", control_id), f"CreateKey returned KeyId {control_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(control_id)}", meta["Arn"]
    ), f"CreateKey returned Arn {meta['Arn']!r}"

    deadline = time.monotonic() + 30.0
    while True:
        control_tags = _tag_map(kms, control_id)
        if control_tags or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert control_tags == {"sim2real": control_name, "aws-scope": "reserved"}, (
        f"the control key's tags read back as {control_tags!r}"
    )

    # Wait until the control key lists, so a key the refused call made would list by now as well.
    deadline = time.monotonic() + 30.0
    while True:
        fresh = _key_ids(kms) - known
        if control_id in fresh or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert control_id in fresh, f"the control key never appeared in ListKeys; {len(fresh)} new key(s)"
    descriptions = {
        kms.describe_key(KeyId=k)["KeyMetadata"].get("Description") for k in sorted(fresh)
    }
    assert refused_name not in descriptions, "a key carrying the refused request's description exists"
    assert control_name in descriptions, (
        f"the control key's description was not among {len(descriptions)} new key description(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
