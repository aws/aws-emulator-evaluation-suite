"""cross-region-backups-replication-of-absent-source-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cross-region-backups-replication-of-absent-source-rejected"
GROUP = "automated_backups"
SERVICES = ["rds"]


def _code_and_message(fn) -> tuple:
    """The (Error.Code, Error.Message) fn raises; an unexpected success raises with the answer."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _replicated_from(rds_dest, instance_arn: str) -> list:
    """Every automated backup the destination lists whose source is instance_arn."""
    pages = rds_dest.get_paginator("describe_db_instance_automated_backups").paginate()
    return [
        b["DBInstanceAutomatedBackupsArn"] for p in pages for b in p["DBInstanceAutomatedBackups"]
        if b.get("DBInstanceArn") == instance_arn
    ]


def _masked(message, values: dict) -> str:
    """message with each run-specific value replaced by its placeholder, for grading by template."""
    text = message or ""
    for placeholder, value in values.items():
        text = text.replace(value, placeholder)
    return text


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Called in a destination that lists the source Region as replication-capable, Start and Stop
    refuse a source ARN naming no instance there with DBInstanceNotFound and no replicated backup
    appears, while Stop for that ARN in the source Region answers InvalidDBInstanceState instead.
    """
    # The replica Region is a second Region by nature: us-east-1, or us-west-2 from us-east-1;
    # each takes backups replicated from the other.
    destination = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    rds_dest = ctx.client("rds", region=destination)

    regions = rds_dest.describe_source_regions(RegionName=ctx.region)["SourceRegions"]
    assert [r["RegionName"] for r in regions] == [ctx.region], (
        f"DescribeSourceRegions for {ctx.region} answered {[r['RegionName'] for r in regions]!r}"
    )
    assert regions[0]["SupportsDBInstanceAutomatedBackupsReplication"] is True, (
        f"the source Region reads {regions[0]!r}"
    )

    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]
    assert re.fullmatch(r"aws[a-z-]*", partition), f"caller ARN partition shape: {partition!r}"
    absent_id = ctx.unique_name("sim2real-rds-abr-absent-")
    absent_arn = f"arn:{partition}:rds:{ctx.region}:{ctx.account}:db:{absent_id}"
    run_values = {"<arn>": absent_arn, "<id>": absent_id, "<region>": ctx.region}
    not_found = ("DBInstanceNotFound", "Requested DB Instance <id> not found in source region <region>")

    code, message = _code_and_message(
        lambda: rds_dest.start_db_instance_automated_backups_replication(
            SourceDBInstanceArn=absent_arn, BackupRetentionPeriod=3
        )
    )
    assert (code, _masked(message, run_values)) == not_found, (
        f"Start for an absent source answered {(code, _masked(message, run_values))!r}"
    )

    stray = _replicated_from(rds_dest, absent_arn)
    assert stray == [], f"the refused Start left replicated backups: {stray!r}"

    # Stop from the destination answers with the same source lookup refusal as Start.
    code, message = _code_and_message(
        lambda: rds_dest.stop_db_instance_automated_backups_replication(SourceDBInstanceArn=absent_arn)
    )
    assert (code, _masked(message, run_values)) == not_found, (
        f"Stop for the absent source answered {(code, _masked(message, run_values))!r}"
    )

    stray = _replicated_from(rds_dest, absent_arn)
    assert stray == [], f"the refused Stop left replicated backups: {stray!r}"

    # The identical Stop sent in the source Region is refused for another reason: nothing there
    # replicates to the calling Region, so the source lookup is what the destination refused on.
    code, message = _code_and_message(
        lambda: ctx.client("rds").stop_db_instance_automated_backups_replication(
            SourceDBInstanceArn=absent_arn
        )
    )
    assert (code, _masked(message, run_values)) == (
        "InvalidDBInstanceState", "DB Instance <arn> is not replicating to the current region."
    ), f"Stop in the source Region answered {(code, _masked(message, run_values))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
