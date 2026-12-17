"""list-received-data-grants-two-acceptance-states-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import re
import ssl
import time
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-received-data-grants-two-acceptance-states-rejected"
GROUP = "data-grants"
SERVICES = ["dataexchange"]

_PENDING = "PENDING_RECEIVER_ACCEPTANCE"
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


def _grantable_data_set(ctx, dx) -> str:
    """A data set with a finalized revision holding one uploaded asset."""
    ds_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT", Name=ctx.unique_name("dx-filter-"),
        Description="acceptance filter source", Tags={"check": CHECK},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    _id(ds_id, "CreateDataSet Id")
    rev_id = _id(dx.create_revision(DataSetId=ds_id, Tags={"check": CHECK})["Id"], "CreateRevision Id")
    data = b"filter source\n"
    md5 = base64.b64encode(hashlib.md5(data).digest()).decode()
    job = dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={"ImportAssetFromSignedUrl": {
            "AssetName": "filter.txt", "DataSetId": ds_id, "RevisionId": rev_id, "Md5Hash": md5,
        }},
    )
    job_id = _id(job["Id"], "import CreateJob Id")
    signed = job["Details"]["ImportAssetFromSignedUrl"]["SignedUrl"]
    parts = urllib.parse.urlsplit(signed if isinstance(signed, str) else "")
    assert parts.scheme == "https" and parts.netloc and parts.path.strip("/"), (
        "import job SignedUrl is not an https URL with a host and an object path"
    )
    req = urllib.request.Request(ctx.endpoint_url(signed), data=data, method="PUT", headers={"Content-MD5": md5})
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
    dx.update_revision(DataSetId=ds_id, RevisionId=rev_id, Finalized=True)
    return ds_id


def _pending_arns(dx) -> set[str]:
    pages = dx.get_paginator("list_received_data_grants").paginate(AcceptanceState=[_PENDING])
    return {g["Arn"] for page in pages for g in page["DataGrantSummaries"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """ListReceivedDataGrants filters on one acceptance state at a time: naming both states fails with
    ValidationException, while the single-state filter lists the caller's own pending grant.
    """
    dx = ctx.client("dataexchange")
    ds_id = _grantable_data_set(ctx, dx)
    grant = dx.create_data_grant(
        Name=ctx.unique_name("dx-filter-grant-"), GrantDistributionScope="NONE",
        ReceiverPrincipal=ctx.account, SourceDataSetId=ds_id,
        EndsAt=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=20),
        Tags={"check": CHECK},
    )
    grant_id, arn = grant["Id"], grant["Arn"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_grant(DataGrantId=grant_id), "ResourceNotFoundException"))
    _id(grant_id, "CreateDataGrant Id")
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:aws[a-z-]*:dataexchange:{re.escape(ctx.region)}:{ctx.account}:data-grants/{re.escape(grant_id)}", arn
    ), "grant ARN is not arn:<partition>:dataexchange:<region>:<account>:data-grants/<grant id>"

    deadline = time.monotonic() + 60.0
    while True:
        if arn in _pending_arns(dx):
            break
        if time.monotonic() > deadline:
            raise AssertionError("the own-account grant never appeared under the pending filter")
        time.sleep(2.0)

    got = _refusal(lambda: dx.list_received_data_grants(AcceptanceState=[_PENDING, "ACCEPTED"]))
    assert got == (
        "ValidationException",
        'The following parameter(s) are not valid: "acceptanceState" must contain less than or equal to 1 items.',
    ), f"ListReceivedDataGrants with two acceptance states gave {got!r}"

    assert arn in _pending_arns(dx), "after the refused listing the pending filter no longer lists the grant"
    after = dx.get_received_data_grant(DataGrantArn=arn)
    assert after["AcceptanceState"] == _PENDING, (
        f"the refused listing moved the grant to {after['AcceptanceState']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
