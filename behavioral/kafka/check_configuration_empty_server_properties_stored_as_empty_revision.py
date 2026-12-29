"""configuration-empty-server-properties-stored-as-empty-revision."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-empty-server-properties-stored-as-empty-revision"
GROUP = "configuration"
SERVICES = ["kafka"]

_SET = b"num.partitions=6\n"


def _unmake(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        # a deleted configuration answers either not-found form, depending on whether its name is reused
        if err["Code"] != "NotFoundException" and err.get("Message") != "Configuration ARN does not exist.":
            raise


def _shape(ctx, name: str, arn) -> str:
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateConfiguration and UpdateConfiguration both accept empty server properties: each makes a
    revision that DescribeConfigurationRevision returns empty, beside the earlier revision's content.
    """
    msk = ctx.client("kafka")
    blank_name = ctx.unique_name("sim2real-cfg-blank-")
    blank = msk.create_configuration(Name=blank_name, KafkaVersions=["3.9.x"], ServerProperties=b"")
    ctx.on_cleanup(lambda a=blank["Arn"]: _unmake(msk, a))
    _shape(ctx, blank_name, blank["Arn"])
    assert (blank["State"], blank["LatestRevision"]["Revision"]) == ("ACTIVE", 1), (
        f"an empty configuration was created {blank['State']!r} at revision {blank['LatestRevision']['Revision']!r}"
    )
    held = msk.describe_configuration_revision(Arn=blank["Arn"], Revision=1)["ServerProperties"]
    assert held == b"", f"the empty configuration's revision 1 holds {held!r}"

    filled_name = ctx.unique_name("sim2real-cfg-emptied-")
    filled = msk.create_configuration(Name=filled_name, KafkaVersions=["3.9.x"], ServerProperties=_SET)
    arn = filled["Arn"]
    ctx.on_cleanup(lambda a=arn: _unmake(msk, a))
    _shape(ctx, filled_name, arn)
    emptied = msk.update_configuration(Arn=arn, ServerProperties=b"")
    assert emptied["LatestRevision"]["Revision"] == 2, (
        f"an update to empty properties answered revision {emptied['LatestRevision']['Revision']!r}"
    )
    second = msk.describe_configuration_revision(Arn=arn, Revision=2)["ServerProperties"]
    assert second == b"", f"revision 2 holds {second!r}, sent no properties"
    first = msk.describe_configuration_revision(Arn=arn, Revision=1)["ServerProperties"]
    assert first == _SET, f"revision 1 now holds {first!r}"
    latest = msk.describe_configuration(Arn=arn)["LatestRevision"]["Revision"]
    assert latest == 2, f"DescribeConfiguration reports latest revision {latest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
