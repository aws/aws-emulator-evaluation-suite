"""update-configuration-revision-description-leaves-configuration-description."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-revision-description-leaves-configuration-description"
GROUP = "configuration-revisions"
SERVICES = ["kafka"]

_ORIGINAL_PROPS = b"log.retention.hours=72\n"
_REVISED_PROPS = b"log.retention.hours=96\n"
_GONE = ("BadRequestException", "Configuration ARN does not exist.")


def _remove_configuration(kafka, arn: str) -> None:
    """Delete the configuration; only the service's answer for an unknown ARN counts as gone."""
    try:
        kafka.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        if (err.get("Code"), err.get("Message")) != _GONE:
            raise


def _revision_descriptions(kafka, arn: str) -> dict:
    """Revision number -> Description (None when absent) over every ListConfigurationRevisions page."""
    out: dict = {}
    token = None
    while True:
        kwargs = {"Arn": arn}
        if token:
            kwargs["NextToken"] = token
        page = kafka.list_configuration_revisions(**kwargs)
        for rev in page.get("Revisions", []):
            out[rev["Revision"]] = rev.get("Description")
        token = page.get("NextToken")
        if not token:
            return out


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
    """A Description passed to UpdateConfiguration labels only the new revision: the configuration's
    own Description and revision 1's stay as created, while revision 2 carries the new text.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-configuration-operations-describe-revision.html
    """
    kafka = ctx.client("kafka")
    name = ctx.unique_name("sim2real-msk-cfgdesc-")
    first_text = f"{name} as created"
    second_text = f"{name} second revision"

    created = kafka.create_configuration(
        Name=name, Description=first_text, ServerProperties=_ORIGINAL_PROPS
    )
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _remove_configuration(kafka, a))
    assert re.fullmatch(
        rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/{re.escape(name)}/[0-9a-f-]+",
        arn,
    ), f"configuration ARN shape: {arn!r}"
    assert created["LatestRevision"]["Revision"] == 1, f"create answered {created['LatestRevision']!r}"

    updated = kafka.update_configuration(
        Arn=arn, Description=second_text, ServerProperties=_REVISED_PROPS
    )
    assert updated["LatestRevision"]["Revision"] == 2, f"update answered {updated['LatestRevision']!r}"

    described = _settle(
        lambda: kafka.describe_configuration(Arn=arn),
        lambda d: d["LatestRevision"]["Revision"] == 2,
        "DescribeConfiguration LatestRevision",
    )
    assert described.get("Description") == first_text, (
        f"configuration Description after the update is {described.get('Description')!r}, "
        f"expected the creation text {first_text!r}"
    )
    assert described["LatestRevision"]["Revision"] == 2, (
        f"DescribeConfiguration LatestRevision is {described['LatestRevision']!r}"
    )
    assert described["LatestRevision"].get("Description") == second_text, (
        f"LatestRevision.Description is {described['LatestRevision'].get('Description')!r}, "
        f"expected {second_text!r}"
    )

    rev1 = kafka.describe_configuration_revision(Arn=arn, Revision=1)
    rev2 = kafka.describe_configuration_revision(Arn=arn, Revision=2)
    assert (rev1.get("Description"), rev1["ServerProperties"]) == (first_text, _ORIGINAL_PROPS), (
        f"revision 1 reads {rev1.get('Description')!r} / {rev1['ServerProperties']!r}"
    )
    assert (rev2.get("Description"), rev2["ServerProperties"]) == (second_text, _REVISED_PROPS), (
        f"revision 2 reads {rev2.get('Description')!r} / {rev2['ServerProperties']!r}"
    )

    listed = _settle(lambda: _revision_descriptions(kafka, arn), lambda m: set(m) == {1, 2},
                     "ListConfigurationRevisions")
    assert listed == {1: first_text, 2: second_text}, (
        f"ListConfigurationRevisions maps revisions to {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
