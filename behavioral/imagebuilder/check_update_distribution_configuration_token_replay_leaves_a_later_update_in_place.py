"""update-distribution-configuration-token-replay-leaves-a-later-update-in-place."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-distribution-configuration-token-replay-leaves-a-later-update-in-place"
GROUP = "idempotency"
SERVICES = ["imagebuilder"]


def _gone(undo, *missing_codes):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _run


def _outputs(region: str, label: str) -> list:
    """One distribution entry for the run's Region, labelled so each update is distinguishable."""
    return [
        {
            "region": region,
            "amiDistributionConfiguration": {
                "name": "sim2real-ami-{{imagebuilder:buildDate}}",
                "amiTags": {"sim2real-stage": label},
            },
        }
    ]


def _stored(ib, arn: str) -> tuple:
    cfg = ib.get_distribution_configuration(distributionConfigurationArn=arn)["distributionConfiguration"]
    entries = cfg["distributions"]
    assert len(entries) == 1, f"expected one stored distribution entry, got {entries!r}"
    return cfg.get("description"), entries[0]["amiDistributionConfiguration"]["amiTags"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateDistributionConfiguration replayed with an earlier clientToken and identical
    parameters succeeds but does not re-apply its settings over a later update.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/APIReference/API_UpdateDistributionConfiguration.html
    """
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ibdc-")

    created = ib.create_distribution_configuration(
        name=name,
        description="created",
        distributions=_outputs(ctx.region, "created"),
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    arn = created["distributionConfigurationArn"]
    ctx.on_cleanup(
        _gone(lambda: ib.delete_distribution_configuration(distributionConfigurationArn=arn),
              "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:imagebuilder:{re.escape(ctx.region)}:{ctx.account}:"
        rf"distribution-configuration/{re.escape(name.lower())}",
        arn,
    ), f"distribution configuration ARN has an unexpected form: {arn!r}"

    first_token = str(uuid.uuid4())
    first = dict(
        distributionConfigurationArn=arn,
        description="first update",
        distributions=_outputs(ctx.region, "first"),
        clientToken=first_token,
    )
    answer = ib.update_distribution_configuration(**first)
    assert answer["distributionConfigurationArn"] == arn, (
        f"the first update named {answer.get('distributionConfigurationArn')!r}, not the configuration updated"
    )
    got = _stored(ib, arn)
    assert got == ("first update", {"sim2real-stage": "first"}), f"after the first update the stored state is {got!r}"

    second_token = str(uuid.uuid4())
    ib.update_distribution_configuration(
        distributionConfigurationArn=arn,
        description="second update",
        distributions=_outputs(ctx.region, "second"),
        clientToken=second_token,
    )
    got = _stored(ib, arn)
    assert got == ("second update", {"sim2real-stage": "second"}), f"after the second update the stored state is {got!r}"

    replay = ib.update_distribution_configuration(**first)
    assert replay["distributionConfigurationArn"] == arn, (
        f"the replay named {replay.get('distributionConfigurationArn')!r}, not the configuration updated"
    )

    got = _stored(ib, arn)
    assert got == ("second update", {"sim2real-stage": "second"}), (
        f"replaying the first update's token changed the stored state to {got!r}; "
        "the later update should still be in place"
    )

    listed = [
        item["arn"]
        for page in ib.get_paginator("list_distribution_configurations").paginate(
            filters=[{"name": "name", "values": [name]}]
        )
        for item in page["distributionConfigurationSummaryList"]
    ]
    assert listed == [arn], f"a name-filtered listing returned {listed!r}, expected only the configuration updated"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
