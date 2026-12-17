"""cancelled-staged-import-never-lands-in-finalized-revision."""
from __future__ import annotations

import base64
import hashlib
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancelled-staged-import-never-lands-in-finalized-revision"
GROUP = "jobs"
SERVICES = ["dataexchange"]

_TERMINAL = {"COMPLETED", "ERROR", "TIMED_OUT", "CANCELLED"}


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message, body) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response
    raise AssertionError(f"expected StartJob to be refused, but it was accepted: {result!r}")


def _md5(body: bytes) -> str:
    return base64.b64encode(hashlib.md5(body).digest()).decode()


def _signed_url_job(dx, data_set_id: str, revision_id: str, asset_name: str, body: bytes) -> dict:
    return dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={
            "ImportAssetFromSignedUrl": {
                "AssetName": asset_name,
                "DataSetId": data_set_id,
                "Md5Hash": _md5(body),
                "RevisionId": revision_id,
            }
        },
    )


def _upload(ctx, job: dict, body: bytes) -> None:
    """PUT the bytes to the upload URL the import job published."""
    url = ctx.endpoint_url(job["Details"]["ImportAssetFromSignedUrl"]["SignedUrl"])
    req = urllib.request.Request(url, data=body, method="PUT", headers={"Content-MD5": _md5(body)})
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"upload to the job's signed URL answered HTTP {resp.status}"


def _settle(ctx, dx, job_id: str) -> dict:
    """Poll GetJob until the job reaches a terminal state."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        job = dx.get_job(JobId=job_id)
        if job["State"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job stayed {job['State']!r} for {cap:.0f}s")
        time.sleep(2)


def _asset_names(dx, data_set_id: str, revision_id: str) -> list:
    pages = dx.get_paginator("list_revision_assets").paginate(
        DataSetId=data_set_id, RevisionId=revision_id
    )
    return sorted(a["Name"] for page in pages for a in page["Assets"])


def _cancel_if_waiting(dx, job_id: str) -> None:
    if dx.get_job(JobId=job_id)["State"] == "WAITING":
        dx.cancel_job(JobId=job_id)


def _drop_revision(dx, data_set_id: str, revision_id: str) -> None:
    """Delete the revision, reopening it first when it is finalized."""
    rev = dx.get_revision(DataSetId=data_set_id, RevisionId=revision_id)
    if rev.get("Finalized"):
        dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=False)
    dx.delete_revision(DataSetId=data_set_id, RevisionId=revision_id)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WAITING import job blocks finalizing its revision; once it is cancelled the revision
    finalizes, and StartJob on the cancelled job is refused so its staged object never lands.
    """
    dx = ctx.client("dataexchange")
    ds = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Description="sim2real staged import",
        Name=ctx.unique_name("sim2real-dx-staged-"),
        Tags={"sim2real": CHECK},
    )
    data_set_id = ds["Id"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_set(DataSetId=data_set_id),
                             "ResourceNotFoundException"))
    rev = dx.create_revision(DataSetId=data_set_id, Comment="sim2real staged revision",
                             Tags={"sim2real": CHECK})
    revision_id = rev["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_revision(dx, data_set_id, revision_id),
                             "ResourceNotFoundException"))

    # Positive control: an import into the open revision completes and adds its asset.
    first_body = b"first object written while the revision is open\n"
    first = _signed_url_job(dx, data_set_id, revision_id, "first.txt", first_body)
    first_id = first["Id"]
    ctx.on_cleanup(_teardown(lambda: _cancel_if_waiting(dx, first_id), "ResourceNotFoundException"))
    _upload(ctx, first, first_body)
    dx.start_job(JobId=first_id)
    done = _settle(ctx, dx, first_id)
    assert done["State"] == "COMPLETED", f"control import ended {done['State']!r}: {done.get('Errors')!r}"
    names = _asset_names(dx, data_set_id, revision_id)
    assert names == ["first.txt"], f"the control import left assets {names!r}"

    second_body = b"second object staged but never imported\n"
    second = _signed_url_job(dx, data_set_id, revision_id, "second.txt", second_body)
    second_id = second["Id"]
    ctx.on_cleanup(_teardown(lambda: _cancel_if_waiting(dx, second_id), "ResourceNotFoundException"))
    assert second["State"] == "WAITING", f"a new job reported {second['State']!r}, expected WAITING"
    _upload(ctx, second, second_body)

    code, message, _ = _refusal(
        lambda: dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=True)
    )
    assert (code, message) == (
        "ConflictException", "Cannot set Finalized to true for a Revision with running Jobs."
    ), f"finalizing beside a WAITING job answered {code!r} {message!r}"
    still_open = dx.get_revision(DataSetId=data_set_id, RevisionId=revision_id)["Finalized"]
    assert still_open is False, f"the refused finalize left Finalized={still_open!r}"

    dx.cancel_job(JobId=second_id)
    cancelled = _settle(ctx, dx, second_id)
    assert cancelled["State"] == "CANCELLED", f"the cancelled job reports {cancelled['State']!r}"
    dx.update_revision(DataSetId=data_set_id, RevisionId=revision_id, Finalized=True)
    finalized = dx.get_revision(DataSetId=data_set_id, RevisionId=revision_id)["Finalized"]
    assert finalized is True, f"with no WAITING job the revision reports Finalized={finalized!r}"

    code, message, body = _refusal(lambda: dx.start_job(JobId=second_id))
    assert (code, message) == (
        "ConflictException",
        "Cannot start the requested Job. To start a Job, it must be in the WAITING state.",
    ), f"StartJob on the cancelled job answered {code!r} {message!r}"
    conflict = (body.get("ResourceType"), body.get("ResourceId") == second_id)
    assert conflict == ("JOB", True), (
        f"the conflict names ResourceType {conflict[0]!r}, ResourceId matches the job: {conflict[1]!r}"
    )

    held = dx.get_job(JobId=second_id)["State"]
    assert held == "CANCELLED", f"the refused StartJob moved the job to {held!r}"
    names = _asset_names(dx, data_set_id, revision_id)
    assert names == ["first.txt"], f"the finalized revision holds {names!r} after the refusal"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
