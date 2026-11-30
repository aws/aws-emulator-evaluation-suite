"""import-inventory-creates-associated-wave-and-application."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-inventory-creates-associated-wave-and-application"
GROUP = "inventory-import"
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


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _named(mgn, op: str, name: str) -> list:
    rows = []
    for page in mgn.get_paginator(op).paginate(filters={}):
        rows.extend(item for item in page["items"] if item["name"] == name)
    return rows


def _remove_entities(mgn, app_name: str, wave_name: str) -> None:
    """Detach and delete the application, then delete the wave, both located by name."""
    for app in _named(mgn, "list_applications", app_name):
        if app.get("waveID"):
            mgn.disassociate_applications(
                waveID=app["waveID"], applicationIDs=[app["applicationID"]]
            )
        mgn.delete_application(applicationID=app["applicationID"])
    for wave in _named(mgn, "list_waves", wave_name):
        mgn.delete_wave(waveID=wave["waveID"])


def _settled(ctx, mgn, import_id: str) -> dict:
    while True:
        rows = mgn.list_imports(filters={"importIDs": [import_id]})["items"]
        if rows and rows[0]["status"] in ("SUCCEEDED", "FAILED"):
            return rows[0]
        assert ctx.time_left() > 45, f"the import stayed unfinished: {rows!r}"
        time.sleep(2)


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
    "dp:api", "plane:data", "requires:mgn-initialized",
)
def run(ctx) -> None:
    """An inventory CSV read from S3 creates the wave and application it names, with the
    application placed in that wave and the counts reported on the finished import task.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mgn-inv-")
    wave_name = ctx.unique_name("sim2real-invwave-")
    app_name = ctx.unique_name("sim2real-invapp-")
    note = "billing front end"

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    sheet = (
        "mgn:wave:name,mgn:app:name,mgn:app:description\n"
        f"{wave_name},{app_name},{note}\n"
    )
    s3.put_object(Bucket=bucket, Key="inventory/servers.csv", Body=sheet.encode())

    ctx.on_cleanup(lambda: _remove_entities(mgn, app_name, wave_name))
    started = mgn.start_import(
        s3BucketSource={"s3Bucket": bucket, "s3Key": "inventory/servers.csv"},
        tags={"sim2real": CHECK},
    )["importTask"]
    assert started["s3BucketSource"]["s3Bucket"] == bucket, (
        f"the import task names source bucket {started['s3BucketSource']!r}"
    )

    task = _settled(ctx, mgn, started["importID"])
    assert task["status"] == "SUCCEEDED", f"the import finished as {task['status']!r}: {task!r}"
    summary = task["summary"]
    counts = {
        part: (summary[part]["createdCount"], summary[part]["modifiedCount"])
        for part in ("waves", "applications", "servers")
    }
    assert counts == {"waves": (1, 0), "applications": (1, 0), "servers": (0, 0)}, (
        f"import summary (created, modified) was {counts!r}"
    )
    errors = mgn.list_import_errors(importID=started["importID"])["items"]
    assert errors == [], f"a clean sheet produced import errors {errors!r}"

    waves = _named(mgn, "list_waves", wave_name)
    apps = _named(mgn, "list_applications", app_name)
    assert len(waves) == 1 and len(apps) == 1, (
        f"found {len(waves)} wave(s) and {len(apps)} application(s) under the imported names"
    )
    assert apps[0].get("waveID") == waves[0]["waveID"], (
        "the imported application is not in the wave its row named"
    )
    assert apps[0].get("description") == note, (
        f"the imported application has description {apps[0].get('description')!r}"
    )
    in_wave = [
        a["applicationID"]
        for page in mgn.get_paginator("list_applications").paginate(
            filters={"waveIDs": [waves[0]["waveID"]]}
        )
        for a in page["items"]
    ]
    assert in_wave == [apps[0]["applicationID"]], (
        f"filtering applications by the new wave returned {len(in_wave)} application(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
