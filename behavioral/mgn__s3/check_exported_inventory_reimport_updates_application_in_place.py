"""exported-inventory-reimport-updates-application-in-place."""
from __future__ import annotations

import csv
import io
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exported-inventory-reimport-updates-application-in-place"
GROUP = "inventory-export"
SERVICES = ["mgn", "s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _wait_task(ctx, lister, id_key: str, task_id: str) -> dict:
    """Poll a ListImports/ListExports filter until the task is SUCCEEDED or FAILED."""
    while True:
        rows = lister(task_id)["items"]
        if rows and rows[0]["status"] in ("SUCCEEDED", "FAILED"):
            return rows[0]
        assert ctx.time_left() > 45, f"{id_key} {task_id[:7]} never finished: {rows!r}"
        time.sleep(2)


def _application(mgn, app_id: str) -> dict:
    rows = mgn.list_applications(filters={"applicationIDs": [app_id]})["items"]
    assert len(rows) == 1, f"ListApplications by id returned {len(rows)} row(s)"
    return rows[0]


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
    "dp:api", "plane:data", "requires:mgn-initialized",
)
def run(ctx) -> None:
    """An inventory export writes the wave and application with their ids to S3, and importing
    that row back with a new description modifies the same application instead of adding one.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mgn-exp-")
    wave_name = ctx.unique_name("sim2real-expwave-")
    app_name = ctx.unique_name("sim2real-expapp-")

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    wave_id = mgn.create_wave(name=wave_name, tags={"sim2real": CHECK})["waveID"]
    ctx.on_cleanup(
        _teardown(lambda: mgn.delete_wave(waveID=wave_id), "ResourceNotFoundException")
    )
    app_id = mgn.create_application(
        name=app_name, description="before", tags={"sim2real": CHECK}
    )["applicationID"]
    ctx.on_cleanup(
        _teardown(
            lambda: mgn.delete_application(applicationID=app_id), "ResourceNotFoundException"
        )
    )
    mgn.associate_applications(waveID=wave_id, applicationIDs=[app_id])
    ctx.on_cleanup(
        _teardown(
            lambda: mgn.disassociate_applications(waveID=wave_id, applicationIDs=[app_id]),
            "ResourceNotFoundException",
        )
    )

    export = mgn.start_export(s3Bucket=bucket, s3Key="export/plan.csv")["exportTask"]
    assert export["s3BucketOwner"] == ctx.account, "the export defaulted to another bucket owner"
    finished = _wait_task(
        ctx, lambda i: mgn.list_exports(filters={"exportIDs": [i]}), "export", export["exportID"]
    )
    assert finished["status"] == "SUCCEEDED", f"the export finished as {finished!r}"
    problems = mgn.list_export_errors(exportID=export["exportID"])["items"]
    assert problems == [], f"the export reported errors {problems!r}"

    body = s3.get_object(Bucket=bucket, Key="export/plan.csv")["Body"].read().decode()
    reader = csv.DictReader(io.StringIO(body))
    header = list(reader.fieldnames or [])
    ours = [row for row in reader if row.get("mgn:app:name") == app_name]
    assert len(ours) == 1, f"the export holds {len(ours)} row(s) for the application"
    row = ours[0]
    assert (row["mgn:app:id"], row["mgn:wave:id"], row["mgn:wave:name"]) == (
        app_id, wave_id, wave_name
    ), "the exported row does not carry the application's id, its wave's id and wave name"
    assert row["mgn:app:description"] == "before", (
        f"the exported description is {row['mgn:app:description']!r}"
    )
    assert row["mgn:account-id"] == ctx.account and row["mgn:region"] == ctx.region, (
        "the exported row names another account or Region"
    )

    row["mgn:app:description"] = "after"
    edited = io.StringIO()
    writer = csv.DictWriter(edited, fieldnames=header, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    writer.writerow(row)
    s3.put_object(Bucket=bucket, Key="import/plan.csv", Body=edited.getvalue().encode())

    reimport = mgn.start_import(
        s3BucketSource={"s3Bucket": bucket, "s3Key": "import/plan.csv"}
    )["importTask"]
    task = _wait_task(
        ctx, lambda i: mgn.list_imports(filters={"importIDs": [i]}), "import",
        reimport["importID"],
    )
    assert task["status"] == "SUCCEEDED", f"the re-import finished as {task!r}"
    apps = task["summary"]["applications"]
    assert (apps["createdCount"], apps["modifiedCount"]) == (0, 1), (
        f"re-import application counts (created, modified) were {apps!r}"
    )
    assert mgn.list_import_errors(importID=reimport["importID"])["items"] == [], (
        "the re-import reported errors"
    )

    after = _application(mgn, app_id)
    assert after["description"] == "after", f"the application reads {after['description']!r}"
    assert after.get("waveID") == wave_id, "the re-import moved the application out of its wave"
    same_name = [
        a["applicationID"]
        for page in mgn.get_paginator("list_applications").paginate(filters={})
        for a in page["items"]
        if a["name"] == app_name
    ]
    assert same_name == [app_id], f"{len(same_name)} application(s) now carry the name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
