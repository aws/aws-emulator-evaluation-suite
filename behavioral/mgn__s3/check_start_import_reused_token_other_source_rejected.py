"""start-import-reused-token-other-source-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-import-reused-token-other-source-rejected"
GROUP = "idempotency"
SERVICES = ["mgn", "s3"]

_TERMINAL = ("SUCCEEDED", "FAILED")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _by_name(mgn, op: str, name: str) -> list:
    found = []
    for page in mgn.get_paginator(op).paginate(filters={}):
        found.extend(item for item in page["items"] if item["name"] == name)
    return found


def _drop_imported(mgn, app_name: str, wave_name: str) -> None:
    """Remove the application and wave an import made, found by the names the CSV gave them."""
    for app in _by_name(mgn, "list_applications", app_name):
        if app.get("waveID"):
            mgn.disassociate_applications(
                waveID=app["waveID"], applicationIDs=[app["applicationID"]]
            )
        mgn.delete_application(applicationID=app["applicationID"])
    for wave in _by_name(mgn, "list_waves", wave_name):
        mgn.delete_wave(waveID=wave["waveID"])


def _finished(ctx, mgn, import_id: str) -> dict:
    while True:
        items = mgn.list_imports(filters={"importIDs": [import_id]})["items"]
        if items and items[0]["status"] in _TERMINAL:
            return items[0]
        assert ctx.time_left() > 45, f"import never reached a terminal status: {items!r}"
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _imports_of(mgn, bucket: str, key: str) -> list:
    hits = []
    for page in mgn.get_paginator("list_imports").paginate(filters={}):
        hits.extend(
            t["importID"] for t in page["items"]
            if t["s3BucketSource"]["s3Bucket"] == bucket and t["s3BucketSource"]["s3Key"] == key
        )
    return hits


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """StartImport replaying a client token with a different source object is refused with
    ConflictException and starts nothing, while replaying it unchanged returns the first import.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mgn-tok-")
    wave_name = ctx.unique_name("sim2real-tokwave-")
    app_name = ctx.unique_name("sim2real-tokapp-")

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    sheet = f"mgn:wave:name,mgn:app:name\n{wave_name},{app_name}\n".encode()
    s3.put_object(Bucket=bucket, Key="plan/first.csv", Body=sheet)
    s3.put_object(Bucket=bucket, Key="plan/second.csv", Body=sheet)

    token = ctx.unique_name("tok-")
    ctx.on_cleanup(lambda: _drop_imported(mgn, app_name, wave_name))
    first = mgn.start_import(
        clientToken=token, s3BucketSource={"s3Bucket": bucket, "s3Key": "plan/first.csv"}
    )["importTask"]
    done = _finished(ctx, mgn, first["importID"])
    assert done["status"] == "SUCCEEDED", f"the first import ended {done!r}"
    assert len(_by_name(mgn, "list_applications", app_name)) == 1, (
        f"the first import did not create application {app_name!r}"
    )

    got = _refusal(
        lambda: mgn.start_import(
            clientToken=token, s3BucketSource={"s3Bucket": bucket, "s3Key": "plan/second.csv"}
        )
    )
    assert got == (
        "ConflictException",
        "Arguments on this idempotent request are inconsistent with arguments used in "
        "previous request(s).",
    ), f"a reused token with another source object answered {got!r}"

    stray = _imports_of(mgn, bucket, "plan/second.csv")
    assert stray == [], f"the refused request still started {len(stray)} import(s)"

    replay = mgn.start_import(
        clientToken=token, s3BucketSource={"s3Bucket": bucket, "s3Key": "plan/first.csv"}
    )["importTask"]
    assert replay["importID"] == first["importID"], (
        "replaying the token with its original source returned a different import"
    )
    mine = _imports_of(mgn, bucket, "plan/first.csv")
    assert mine == [first["importID"]], (
        f"ListImports holds {len(mine)} import(s) of the first object, expected exactly the first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
