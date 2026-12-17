"""update-configuration-latest-revision-agrees-with-described-revision."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-latest-revision-agrees-with-described-revision"
GROUP = "configuration"
SERVICES = ["kafka"]

_FIRST = b"auto.create.topics.enable=false\nlog.retention.hours=48\n"
_SECOND = b"auto.create.topics.enable=true\nlog.retention.hours=72\n"


def _await(read, settled, *, limit_s: float, what: str):
    """read() until settled(value); reads at once, then sleeps 2 s between reads."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} not reached within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _to_ms(revision: dict) -> dict:
    """Revision, Description and CreationTime, the time cut to the millisecond the reads report."""
    stamp = revision.get("CreationTime")
    if stamp is not None:
        stamp = stamp.replace(microsecond=stamp.microsecond // 1000 * 1000)
    return {"Revision": revision.get("Revision"), "Description": revision.get("Description"),
            "CreationTime": stamp}


def _drop_configuration(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConfiguration answers the configuration's Arn and a LatestRevision whose Revision,
    Description and CreationTime are the ones DescribeConfigurationRevision and DescribeConfiguration report.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-configuration-operations-update.html
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfg-rev-")
    made = msk.create_configuration(
        Name=name, Description="initial revision", KafkaVersions=["3.9.x"], ServerProperties=_FIRST
    )
    arn = made["Arn"]
    ctx.on_cleanup(lambda a=arn: _drop_configuration(msk, a))
    ready = _await(
        lambda: msk.describe_configuration(Arn=arn), lambda d: d.get("State") != "CREATING",
        limit_s=120.0, what="the configuration leaving CREATING",
    )
    assert ready["State"] == "ACTIVE", f"the configuration settled in {ready['State']!r}"

    note = f"second revision {name[-6:]}"
    answer = msk.update_configuration(Arn=arn, Description=note, ServerProperties=_SECOND)
    assert answer["Arn"] == arn, "UpdateConfiguration answered an Arn other than the updated one"
    latest = answer["LatestRevision"]
    assert sorted(latest) == ["CreationTime", "Description", "Revision"], (
        f"LatestRevision carries the fields {sorted(latest)!r}"
    )
    assert latest["Revision"] == 2, f"the first update answered revision {latest['Revision']!r}"
    assert latest["Description"] == note, f"LatestRevision.Description is {latest['Description']!r}"

    revision = msk.describe_configuration_revision(Arn=arn, Revision=2)
    from_revision = _to_ms(revision)
    assert from_revision == _to_ms(latest), (
        f"DescribeConfigurationRevision reports {from_revision!r}; UpdateConfiguration answered {latest!r}"
    )
    assert revision["ServerProperties"] == _SECOND, f"revision 2 holds {revision['ServerProperties']!r}"

    described = _await(
        lambda: msk.describe_configuration(Arn=arn), lambda d: d["LatestRevision"]["Revision"] == 2,
        limit_s=120.0, what="DescribeConfiguration reporting revision 2",
    )
    assert _to_ms(described["LatestRevision"]) == _to_ms(latest), (
        f"DescribeConfiguration's LatestRevision {described['LatestRevision']!r} differs from {latest!r}"
    )
    first = msk.describe_configuration_revision(Arn=arn, Revision=1)
    assert first["CreationTime"] <= latest["CreationTime"], (
        f"revision 2 was created at {latest['CreationTime']!r}, before revision 1 at {first['CreationTime']!r}"
    )
    assert (first["Description"], first["ServerProperties"]) == ("initial revision", _FIRST), (
        f"revision 1 now reads {first['Description']!r} / {first['ServerProperties']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
