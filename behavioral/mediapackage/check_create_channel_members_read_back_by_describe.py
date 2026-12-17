"""create-channel-members-read-back-by-describe."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-members-read-back-by-describe"
GROUP = "state"
SERVICES = ["mediapackage"]


def _drop_channel(mp, channel_id):
    """Delete the channel; a channel already gone counts as deleted."""
    try:
        mp.delete_channel(Id=channel_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _ingest_pairs(channel):
    """(Id, Url) of every input URL a channel description carries."""
    return sorted((e["Id"], e["Url"]) for e in channel["HlsIngest"]["IngestEndpoints"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeChannel returns the Id, Description and Tags CreateChannel was given, value for value,
    and the same pair of input URLs the create answered with, unchanged on a second read.

    Reference: https://docs.aws.amazon.com/mediapackage/latest/ug/channels-create.html
    """
    mp = ctx.client("mediapackage")
    channel_id = ctx.unique_name("sim2real-mpread-")
    description = f"read-back probe for {channel_id}"
    given_tags = {"sim2real": "create-read-back", "tier": "gold", "Stage": "Blue-1"}

    created = mp.create_channel(Id=channel_id, Description=description, Tags=given_tags)
    ctx.on_cleanup(lambda cid=channel_id: _drop_channel(mp, cid))

    assert created["Id"] == channel_id, f"CreateChannel answered Id {created['Id']!r}"
    arn_form = rf"arn:aws[a-z-]*:mediapackage:{re.escape(ctx.region)}:{ctx.account}:channels/[0-9a-f]{{32}}"
    assert re.fullmatch(arn_form, created["Arn"]), (
        f"CreateChannel answered an Arn of length {len(created['Arn'])} not in the channels/<32 hex> form"
    )
    created_urls = _ingest_pairs(created)
    assert len(created_urls) == 2, (
        f"CreateChannel answered {len(created_urls)} input URLs, expected the documented pair"
    )
    for ingest_id, url in created_urls:
        assert ingest_id, "CreateChannel answered an input URL with an empty Id"
        assert re.fullmatch(r"https://[^/\s]+/\S+", url), (
            f"CreateChannel answered an input Url of length {len(url)} that is not an https:// URL"
        )
    assert created_urls[0] != created_urls[1], "CreateChannel answered one input URL twice"

    described = mp.describe_channel(Id=channel_id)
    assert described["Id"] == channel_id, (
        f"DescribeChannel returned Id {described['Id']!r}, expected {channel_id!r}"
    )
    assert described.get("Description") == description, (
        f"DescribeChannel returned Description {described.get('Description')!r}, "
        f"expected {description!r}"
    )
    assert described.get("Tags") == given_tags, (
        f"DescribeChannel returned Tags {described.get('Tags')!r}, expected {given_tags!r}"
    )
    assert described["Arn"] == created["Arn"], (
        "DescribeChannel's Arn differs from the one CreateChannel returned"
    )
    described_urls = _ingest_pairs(described)
    assert described_urls == created_urls, (
        "DescribeChannel's input URL ids/urls differ from CreateChannel's: "
        f"{len(described_urls)} read back, {len(set(described_urls) & set(created_urls))} in common"
    )

    again = mp.describe_channel(Id=channel_id)
    assert _ingest_pairs(again) == created_urls, (
        "a second DescribeChannel returned different input URLs from the first"
    )
    assert again.get("Tags") == given_tags and again.get("Description") == description, (
        f"a second DescribeChannel changed Tags/Description: {again.get('Tags')!r} "
        f"{again.get('Description')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
