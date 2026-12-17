"""list-jobs-entries-agree-with-get-job-after-signed-url-round-trip."""
from __future__ import annotations

import base64
import hashlib
import re
import ssl
import time
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-jobs-entries-agree-with-get-job-after-signed-url-round-trip"
GROUP = "listing-consistency"
SERVICES = ["dataexchange"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")  # the model's Id pattern
_COMPARED = ("Arn", "CreatedAt", "Id", "State", "Type", "UpdatedAt")
_TERMINAL = {"COMPLETED", "ERROR", "TIMED_OUT", "CANCELLED"}


def _id_of(value, label):
    """``value``, asserted to carry the model's Id form."""
    assert isinstance(value, str) and _ID.fullmatch(value), f"{label} has an unexpected shape ({len(str(value))} chars)"
    return value


def _https_url(value, label):
    """``value``, asserted to be an https URL naming a host."""
    parts = urllib.parse.urlsplit(value)
    assert parts.scheme == "https" and parts.hostname, (
        f"{label} has scheme {parts.scheme!r} and host present={bool(parts.hostname)!r}"
    )
    return value


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes mean the resource is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return _run


def _settled(dx, job_id, budget_s):
    """GetJob once the job reaches a terminal state; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        job = dx.get_job(JobId=job_id)
        if job["State"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _listed_jobs(dx, ds_id, rev_id):
    pages = dx.get_paginator("list_jobs").paginate(DataSetId=ds_id, RevisionId=rev_id)
    return {j["Id"]: j for page in pages for j in page["Jobs"]}


def _agree(listed, got, label):
    for key in _COMPARED:
        assert listed.get(key) == got.get(key), (
            f"{label}: ListJobs {key}={listed.get(key)!r} but GetJob {key}={got.get(key)!r}"
        )
    assert listed.get("Errors", []) == got.get("Errors", []), (
        f"{label}: ListJobs Errors={listed.get('Errors')!r} but GetJob Errors={got.get('Errors')!r}"
    )


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Bytes PUT to an import job's signed URL come back unchanged from an export job's signed URL, and each
    finished job's ListJobs entry for the revision agrees with GetJob on id, ARN, type, state and times."""
    dx = ctx.client("dataexchange")
    tls = _ssl_context(ctx.http_verify)
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, (left - 60.0) / 2))

    ds = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-dx-jobs-"),
        Description="signed URL import then export",
        Tags={"sim2real": CHECK},
    )
    ds_id = _id_of(ds["Id"], "CreateDataSet Id")
    ctx.on_cleanup(_gone_ok(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    rev_id = dx.create_revision(DataSetId=ds_id, Comment="job listing", Tags={"sim2real": CHECK})["Id"]
    _id_of(rev_id, "CreateRevision Id")
    ctx.on_cleanup(
        _gone_ok(lambda: dx.delete_revision(DataSetId=ds_id, RevisionId=rev_id), "ResourceNotFoundException")
    )

    payload = ("ledger,amount\n" + "".join(f"row-{n},{n * 7}\n" for n in range(40))).encode()
    digest = base64.b64encode(hashlib.md5(payload).digest()).decode()
    importer = dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={
            "ImportAssetFromSignedUrl": {
                "AssetName": "ledger.csv",
                "DataSetId": ds_id,
                "RevisionId": rev_id,
                "Md5Hash": digest,
            }
        },
    )
    import_id = _id_of(importer["Id"], "import CreateJob Id")
    put_url = ctx.endpoint_url(_https_url(importer["Details"]["ImportAssetFromSignedUrl"]["SignedUrl"], "the import signed URL"))
    upload = urllib.request.Request(put_url, data=payload, method="PUT", headers={"Content-MD5": digest})
    with urllib.request.urlopen(upload, timeout=60, context=tls) as resp:
        put_status = resp.status
    assert put_status == 200, f"PUT to the import signed URL answered HTTP {put_status}"
    dx.start_job(JobId=import_id)
    imported = _settled(dx, import_id, budget)
    assert imported["State"] == "COMPLETED", f"import job ended {imported['State']!r}: {imported.get('Errors')!r}"

    pages = dx.get_paginator("list_revision_assets").paginate(DataSetId=ds_id, RevisionId=rev_id)
    assets = [a for page in pages for a in page["Assets"]]
    assert [a["Name"] for a in assets] == ["ledger.csv"], f"revision holds assets {[a['Name'] for a in assets]!r}"
    asset_id = _id_of(assets[0]["Id"], "ListRevisionAssets asset Id")

    exporter = dx.create_job(
        Type="EXPORT_ASSET_TO_SIGNED_URL",
        Details={"ExportAssetToSignedUrl": {"AssetId": asset_id, "DataSetId": ds_id, "RevisionId": rev_id}},
    )
    export_id = _id_of(exporter["Id"], "export CreateJob Id")
    assert export_id != import_id, "the export job carries the import job's id"
    dx.start_job(JobId=export_id)
    exported = _settled(dx, export_id, budget)
    assert exported["State"] == "COMPLETED", f"export job ended {exported['State']!r}: {exported.get('Errors')!r}"
    get_url = ctx.endpoint_url(_https_url(exported["Details"]["ExportAssetToSignedUrl"]["SignedUrl"], "the export signed URL"))
    with urllib.request.urlopen(urllib.request.Request(get_url, method="GET"), timeout=60, context=tls) as resp:
        fetched = resp.read()
    assert fetched == payload, f"exported {len(fetched)} bytes differ from the {len(payload)} imported"

    listed = _listed_jobs(dx, ds_id, rev_id)
    assert set(listed) == {import_id, export_id}, (
        f"ListJobs for the revision returned {len(listed)} jobs, expected exactly the import and the export"
    )
    _agree(listed[import_id], imported, "import job")
    _agree(listed[export_id], exported, "export job")
    listed_import = listed[import_id]["Details"]["ImportAssetFromSignedUrl"]
    assert (listed_import["AssetName"], listed_import["Md5Hash"]) == ("ledger.csv", digest), (
        f"the listed import job details name {listed_import.get('AssetName')!r} / {listed_import.get('Md5Hash')!r}"
    )
    listed_export = listed[export_id]["Details"]["ExportAssetToSignedUrl"]
    assert listed_export["AssetId"] == asset_id, "the listed export job names a different asset"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
