"""update-artifact-renames-and-rewrites-properties."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-artifact-renames-and-rewrites-properties"
GROUP = "update"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:artifact/[0-9a-f]{32}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str):
    """Call ``read()`` until ``done(result)`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {result!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateArtifact renames an artifact and merges its Properties entries into the stored map,
    PropertiesToRemove dropping a key, while the ARN, source and type hold; Describe and a
    SourceUri-filtered List agree.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateArtifact.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-upart-")
    renamed = f"{name}-v2"
    source_uri = f"https://example.com/datasets/{name}/train.csv"

    created = sm.create_artifact(
        ArtifactName=name,
        Source={"SourceUri": source_uri},
        ArtifactType="DataSet",
        Properties={"owner": "team-a", "stage": "raw", "format": "csv"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ArtifactArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_artifact(ArtifactArn=arn), "ResourceNotFound"))
    assert _ARN.match(arn), f"CreateArtifact returned an ARN of shape {arn!r}"

    before = _poll(
        ctx,
        lambda: sm.describe_artifact(ArtifactArn=arn),
        lambda d: d.get("ArtifactName") == name,
        "DescribeArtifact never showed the created artifact",
    )
    assert before["Properties"] == {"owner": "team-a", "stage": "raw", "format": "csv"}, (
        f"created properties read back as {before['Properties']!r}"
    )

    updated = sm.update_artifact(
        ArtifactArn=arn,
        ArtifactName=renamed,
        Properties={"stage": "curated", "rows": "120"},
        PropertiesToRemove=["owner"],
    )
    assert updated["ArtifactArn"] == arn, "UpdateArtifact returned a different ARN from CreateArtifact"

    want = {"stage": "curated", "rows": "120", "format": "csv"}
    after = _poll(
        ctx,
        lambda: sm.describe_artifact(ArtifactArn=arn),
        lambda d: d.get("ArtifactName") == renamed,
        "DescribeArtifact never showed the new name",
    )
    assert after["Properties"] == want, f"properties after the update were {after['Properties']!r}"
    assert after["Source"]["SourceUri"] == source_uri, f"SourceUri became {after['Source']!r}"
    assert after["ArtifactType"] == "DataSet", f"ArtifactType became {after['ArtifactType']!r}"
    assert after["CreationTime"] == before["CreationTime"], "CreationTime moved on update"
    assert after["LastModifiedTime"] > before["LastModifiedTime"], (
        f"LastModifiedTime did not advance from {before['LastModifiedTime']!r} to {after['LastModifiedTime']!r}"
    )

    summaries = _poll(
        ctx,
        lambda: sm.list_artifacts(SourceUri=source_uri)["ArtifactSummaries"],
        lambda rows: [r.get("ArtifactName") for r in rows if r["ArtifactArn"] == arn] == [renamed],
        "ListArtifacts filtered by SourceUri never showed the renamed artifact",
    )
    assert [r["ArtifactArn"] for r in summaries] == [arn], (
        f"ListArtifacts for this SourceUri returned {len(summaries)} artifacts, expected only this one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
