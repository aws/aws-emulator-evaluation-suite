"""update-configuration-identical-server-properties-appends-revision."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-identical-server-properties-appends-revision"
GROUP = "configuration-revisions"
SERVICES = ["kafka"]

_PROPS = b"num.partitions=4\ndefault.replication.factor=2\n"
_GONE = ("BadRequestException", "Configuration ARN does not exist.")


def _remove_configuration(kafka, arn: str) -> None:
    """Delete the configuration; only the service's answer for an unknown ARN counts as gone."""
    try:
        kafka.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        if (err.get("Code"), err.get("Message")) != _GONE:
            raise


def _listed_revisions(kafka, arn: str) -> set:
    """Every revision number ListConfigurationRevisions reports, across all pages."""
    seen: set = set()
    token = None
    while True:
        kwargs = {"Arn": arn}
        if token:
            kwargs["NextToken"] = token
        page = kafka.list_configuration_revisions(**kwargs)
        seen.update(r["Revision"] for r in page.get("Revisions", []))
        token = page.get("NextToken")
        if not token:
            return seen


def _settle(read, done, what: str, budget_s: float = 90.0):
    """Read until done(value) holds; reads at once, then every 2 s, and raises when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConfiguration with ServerProperties identical to the latest revision is not a no-op:
    it appends a new revision holding the same bytes, and both revisions stay readable.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-configuration-operations-describe-revision.html
    """
    kafka = ctx.client("kafka")
    name = ctx.unique_name("sim2real-msk-cfgsame-")

    created = kafka.create_configuration(Name=name, ServerProperties=_PROPS)
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _remove_configuration(kafka, a))
    assert re.fullmatch(
        rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/{re.escape(name)}/[0-9a-f-]+",
        arn,
    ), f"configuration ARN shape: {arn!r}"
    assert created["LatestRevision"]["Revision"] == 1, f"create answered {created['LatestRevision']!r}"

    updated = kafka.update_configuration(Arn=arn, ServerProperties=_PROPS)
    assert updated["Arn"] == arn, "UpdateConfiguration answered a different configuration ARN"
    assert updated["LatestRevision"]["Revision"] == 2, (
        f"an unchanged update answered LatestRevision {updated['LatestRevision']!r}, expected revision 2"
    )

    described = _settle(
        lambda: kafka.describe_configuration(Arn=arn),
        lambda d: d["LatestRevision"]["Revision"] == 2,
        "DescribeConfiguration LatestRevision",
    )
    assert described["LatestRevision"]["Revision"] == 2, (
        f"DescribeConfiguration LatestRevision is {described['LatestRevision']!r}"
    )
    for number in (1, 2):
        rev = kafka.describe_configuration_revision(Arn=arn, Revision=number)
        assert rev["ServerProperties"] == _PROPS, (
            f"revision {number} holds {rev['ServerProperties']!r}, expected {_PROPS!r}"
        )

    revisions = _settle(lambda: _listed_revisions(kafka, arn), lambda r: 2 in r,
                        "ListConfigurationRevisions")
    assert revisions == {1, 2}, f"ListConfigurationRevisions reports revisions {sorted(revisions)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
