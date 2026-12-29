"""list-configurations-item-tracks-latest-revision-after-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configurations-item-tracks-latest-revision-after-update"
GROUP = "configuration"
SERVICES = ["kafka"]

_V1 = b"auto.create.topics.enable=false\n"
_V2 = b"auto.create.topics.enable=true\nnum.partitions=4\n"


def _discard(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        # a deleted configuration answers either not-found form, depending on whether its name is reused
        if err["Code"] != "NotFoundException" and err.get("Message") != "Configuration ARN does not exist.":
            raise


def _config_arn(ctx, name: str, arn) -> str:
    """Assert ``arn`` is this run's configuration ARN for ``name``; return its trailing id segment."""
    found = re.fullmatch(
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/{re.escape(name)}/"
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-\d+)",
        arn or "",
    )
    assert found, (
        "CreateConfiguration answered an ARN not of the form "
        f"arn:<partition>:kafka:<region>:<account>:configuration/<name>/<uuid>-<n> ({len(arn or '')} chars)"
    )
    return found.group(1)


def _listed(msk, arn: str, ctx):
    """The ListConfigurations item for ``arn``, or None, paging until the token is gone."""
    token = None
    while True:
        page = msk.list_configurations(**({"NextToken": token} if token else {}))
        for item in page.get("Configurations", []):
            if item["Arn"] == arn:
                return item
        token = page.get("NextToken")
        if not token or (ctx.time_left() or 900.0) < 30:
            return None


def _view(entry) -> dict:
    """The fields a listing and a describe both carry, timestamps at millisecond precision."""
    latest = entry["LatestRevision"]
    return {
        "Arn": entry["Arn"],
        "Name": entry["Name"],
        "State": entry["State"],
        "Description": entry.get("Description"),
        "KafkaVersions": entry.get("KafkaVersions"),
        "CreationTime": entry["CreationTime"].isoformat(timespec="milliseconds"),
        "LatestRevision": (
            latest["Revision"], latest.get("Description"),
            latest["CreationTime"].isoformat(timespec="milliseconds"),
        ),
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After UpdateConfiguration, a configuration's ListConfigurations item moves to the new
    LatestRevision and its description, keeps the description and versions it was created with, and
    agrees field for field with DescribeConfiguration.
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfg-listed-")
    made = msk.create_configuration(
        Name=name, Description="created for listing", KafkaVersions=["3.8.x", "3.9.x"], ServerProperties=_V1
    )
    arn = made["Arn"]
    ctx.on_cleanup(lambda a=arn: _discard(msk, a))
    _config_arn(ctx, name, arn)
    assert made["State"] == "ACTIVE", f"the configuration was created {made['State']!r}"

    note = "second revision for listing"
    updated = msk.update_configuration(Arn=arn, Description=note, ServerProperties=_V2)
    assert updated["LatestRevision"]["Revision"] == 2, (
        f"the update answered revision {updated['LatestRevision']['Revision']!r}"
    )

    stop = time.monotonic() + 90.0
    item = _listed(msk, arn, ctx)
    while (item is None or item["LatestRevision"]["Revision"] != 2) and time.monotonic() < stop:
        time.sleep(2.0)  # the listing may trail the update
        item = _listed(msk, arn, ctx)
    assert item is not None, "ListConfigurations never listed the configuration"
    listed = _view(item)
    assert listed["LatestRevision"][:2] == (2, note), (
        f"the listed latest revision is {listed['LatestRevision'][:2]!r}"
    )
    assert (listed["Name"], listed["State"], listed["Description"]) == (name, "ACTIVE", "created for listing"), (
        f"the listed item reads {listed['Name'] == name} / {listed['State']!r} / {listed['Description']!r}"
    )
    assert listed["KafkaVersions"] == ["3.8.x", "3.9.x"], f"the listed versions are {listed['KafkaVersions']!r}"

    described = _view(msk.describe_configuration(Arn=arn))
    assert listed == described, f"ListConfigurations has {listed!r}; DescribeConfiguration has {described!r}"
    second = msk.describe_configuration_revision(Arn=arn, Revision=2)
    assert (second["Description"], second["ServerProperties"]) == (note, _V2), (
        f"revision 2 reads {second['Description']!r} / {second['ServerProperties']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
