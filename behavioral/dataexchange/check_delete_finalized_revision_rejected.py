"""delete-finalized-revision-rejected."""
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

CHECK = "delete-finalized-revision-rejected"
GROUP = "revisions"
SERVICES = ["dataexchange"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")


def _id(value, what: str) -> str:
    """``value`` when it has the documented resource id form (30 to 40 alphanumerics)."""
    assert isinstance(value, str) and _ID.fullmatch(value), f"{what} is not a 30-40 character alphanumeric id"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {got!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _import_one_asset(ctx, dx, ds_id: str, rev_id: str) -> None:
    """Upload one small asset into the revision through an IMPORT_ASSET_FROM_SIGNED_URL job."""
    body = b"kept until unfinalized\n"
    md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
    job = dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={"ImportAssetFromSignedUrl": {
            "AssetName": "kept.txt", "DataSetId": ds_id, "RevisionId": rev_id, "Md5Hash": md5,
        }},
    )
    job_id = _id(job["Id"], "import CreateJob Id")
    signed = job["Details"]["ImportAssetFromSignedUrl"]["SignedUrl"]
    parts = urllib.parse.urlsplit(signed if isinstance(signed, str) else "")
    assert parts.scheme == "https" and parts.netloc and parts.path.strip("/"), (
        "import job SignedUrl is not an https URL with a host and an object path"
    )
    req = urllib.request.Request(ctx.endpoint_url(signed), data=body, method="PUT", headers={"Content-MD5": md5})
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"asset upload answered HTTP {resp.status}"
    dx.start_job(JobId=job_id)
    deadline = time.monotonic() + 120.0
    while True:
        state = dx.get_job(JobId=job_id)["State"]
        if state in {"COMPLETED", "ERROR", "TIMED_OUT"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"import job stayed {state!r} past its deadline")
        time.sleep(2.0)
    assert state == "COMPLETED", f"import job ended {state!r}, expected COMPLETED"


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """DeleteRevision on a finalized revision fails with ConflictException and leaves the revision and
    its asset in place; once UpdateRevision unfinalizes it, the same delete succeeds and it is gone.
    """
    dx = ctx.client("dataexchange")
    ds_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT", Name=ctx.unique_name("dx-final-"),
        Description="finalized revision delete", Tags={"check": CHECK},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    _id(ds_id, "CreateDataSet Id")
    rev_id = _id(dx.create_revision(DataSetId=ds_id, Comment="finalized", Tags={"check": CHECK})["Id"],
                 "CreateRevision Id")
    _import_one_asset(ctx, dx, ds_id, rev_id)

    dx.update_revision(DataSetId=ds_id, RevisionId=rev_id, Finalized=True)
    before = dx.get_revision(DataSetId=ds_id, RevisionId=rev_id)
    assert before["Finalized"] is True, f"revision reads Finalized={before['Finalized']!r} after finalizing"

    got = _refusal(lambda: dx.delete_revision(DataSetId=ds_id, RevisionId=rev_id))
    assert got == ("ConflictException", "Cannot take action on a Finalized Revision."), (
        f"DeleteRevision on a finalized revision gave {got!r}"
    )

    kept = dx.get_revision(DataSetId=ds_id, RevisionId=rev_id)
    assert kept["Finalized"] is True, f"the refused delete left Finalized={kept['Finalized']!r}"
    names = [a["Name"] for page in dx.get_paginator("list_revision_assets").paginate(
        DataSetId=ds_id, RevisionId=rev_id) for a in page["Assets"]]
    assert names == ["kept.txt"], f"after the refused delete the revision lists assets {names!r}"

    dx.update_revision(DataSetId=ds_id, RevisionId=rev_id, Finalized=False)
    reopened = dx.get_revision(DataSetId=ds_id, RevisionId=rev_id)
    assert reopened["Finalized"] is False, f"revision reads Finalized={reopened['Finalized']!r} after unfinalizing"

    dx.delete_revision(DataSetId=ds_id, RevisionId=rev_id)
    gone = _refusal(lambda: dx.get_revision(DataSetId=ds_id, RevisionId=rev_id))
    assert gone == ("ResourceNotFoundException", "The requested resource was not found."), (
        f"GetRevision after the delete gave {gone!r}"
    )
    listed = [r["Id"] for page in dx.get_paginator("list_data_set_revisions").paginate(DataSetId=ds_id)
              for r in page["Revisions"]]
    assert rev_id not in listed, f"the deleted revision is still listed among {len(listed)} revisions"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
