"""list-data-grants-entry-agrees-with-get-data-grant."""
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

CHECK = "list-data-grants-entry-agrees-with-get-data-grant"
GROUP = "listing-consistency"
SERVICES = ["dataexchange"]

_COMPARED = (
    "AcceptanceState", "Arn", "CreatedAt", "DataSetId", "EndsAt", "Id", "Name",
    "ReceiverPrincipal", "SenderPrincipal", "SourceDataSetId", "UpdatedAt",
)
_ID = re.compile(r"[a-zA-Z0-9]{30,40}")  # the model's Id pattern
_MISSING = "The requested resource was not found."


def _shaped_id(value, label):
    """Return ``value`` once it has the model's Id form."""
    assert isinstance(value, str) and _ID.fullmatch(value), f"{label} has an unexpected shape ({len(str(value))} chars)"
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


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _grant_entry(dx, grant_id):
    for page in dx.get_paginator("list_data_grants").paginate():
        for entry in page["DataGrantSummaries"]:
            if entry["Id"] == grant_id:
                return entry
    return None


def _until(probe, done, what, budget_s):
    """Poll ``probe()`` until ``done(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_open_revision(dx, ds_id, rev_id):
    """Delete the revision unless it is finalized: a finalized one is refused and goes with its data set."""
    if not dx.get_revision(DataSetId=ds_id, RevisionId=rev_id)["Finalized"]:
        dx.delete_revision(DataSetId=ds_id, RevisionId=rev_id)


def _finalized_source(ctx, dx, budget_s):
    """An owned data set holding one finalized revision with one imported asset."""
    ds_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-dx-grantsrc-"),
        Description="source of a data grant",
        Tags={"sim2real": CHECK},
    )["Id"]
    _shaped_id(ds_id, "CreateDataSet Id")
    ctx.on_cleanup(_gone_ok(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    rev_id = dx.create_revision(DataSetId=ds_id, Comment="granted revision", Tags={"sim2real": CHECK})["Id"]
    _shaped_id(rev_id, "CreateRevision Id")
    ctx.on_cleanup(_gone_ok(lambda: _drop_open_revision(dx, ds_id, rev_id), "ResourceNotFoundException"))
    body =b"station,reading\nnorth,12\nsouth,9\n"
    md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
    job = dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={"ImportAssetFromSignedUrl": {
            "AssetName": "readings.csv", "DataSetId": ds_id, "RevisionId": rev_id, "Md5Hash": md5,
        }},
    )
    job_id = _shaped_id(job["Id"], "CreateJob Id")
    signed = job["Details"]["ImportAssetFromSignedUrl"]["SignedUrl"]
    parts = urllib.parse.urlsplit(signed)
    assert parts.scheme == "https" and parts.hostname, (
        f"the import signed URL has scheme {parts.scheme!r} and host present={bool(parts.hostname)!r}"
    )
    url = ctx.endpoint_url(signed)
    put = urllib.request.Request(url, data=body, method="PUT", headers={"Content-MD5": md5})
    with urllib.request.urlopen(put, timeout=60, context=_ssl_context(ctx.http_verify)) as resp:
        status = resp.status
    assert status == 200, f"PUT to the import signed URL answered HTTP {status}"
    dx.start_job(JobId=job_id)
    final = _until(lambda: dx.get_job(JobId=job_id),
                   lambda j: j["State"] in {"COMPLETED", "ERROR", "TIMED_OUT"}, "import job terminal", budget_s)
    assert final["State"] == "COMPLETED", f"import job ended {final['State']!r}: {final.get('Errors')!r}"
    dx.update_revision(DataSetId=ds_id, RevisionId=rev_id, Finalized=True)
    return ds_id


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A data grant's ListDataGrants entry agrees with GetDataGrant field by field while it is pending,
    and once DeleteDataGrant returns the grant leaves the listing and GetDataGrant fails not-found."""
    dx = ctx.client("dataexchange")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, (left - 60.0) / 3))
    source_id = _finalized_source(ctx, dx, budget)

    ends_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=14)).replace(microsecond=0)
    grant_name = ctx.unique_name("sim2real-dx-grant-")
    grant = dx.create_data_grant(
        Name=grant_name,
        GrantDistributionScope="NONE",
        ReceiverPrincipal=ctx.account,
        SourceDataSetId=source_id,
        EndsAt=ends_at,
        Description="grant compared between list and get",
        Tags={"sim2real": CHECK},
    )
    grant_id = _shaped_id(grant["Id"], "CreateDataGrant Id")
    grant_form = rf"arn:[^:]+:dataexchange:{re.escape(ctx.region)}:{ctx.account}:data-grants/{re.escape(grant_id)}"
    assert re.fullmatch(grant_form, grant["Arn"]), "CreateDataGrant Arn is not this grant's ARN in this Region and account"
    ctx.on_cleanup(_gone_ok(lambda: dx.delete_data_grant(DataGrantId=grant_id), "ResourceNotFoundException"))

    listed = _until(lambda: _grant_entry(dx, grant_id), lambda e: e is not None,
                    "the new grant appearing in ListDataGrants", budget)
    got = dx.get_data_grant(DataGrantId=grant_id)
    for key in _COMPARED:
        assert listed.get(key) == got.get(key), (
            f"ListDataGrants {key}={listed.get(key)!r} but GetDataGrant {key}={got.get(key)!r}"
        )
    assert ("AcceptedAt" in listed, "AcceptedAt" in got) == (False, False), (
        f"a pending grant carries AcceptedAt in list={'AcceptedAt' in listed!r}, get={'AcceptedAt' in got!r}"
    )
    assert got["AcceptanceState"] == "PENDING_RECEIVER_ACCEPTANCE", f"new grant reads {got['AcceptanceState']!r}"
    assert (got["Name"], got["SourceDataSetId"]) == (grant_name, source_id), (
        f"GetDataGrant names {got['Name']!r} over source match={got['SourceDataSetId'] == source_id!r}"
    )
    assert got["SenderPrincipal"] == ctx.account and got["ReceiverPrincipal"] == ctx.account, (
        "a grant this account made to itself names a different sender or receiver"
    )
    assert got["EndsAt"] == ends_at, f"GetDataGrant EndsAt {got['EndsAt']!r}, sent {ends_at!r}"
    _shaped_id(got["DataSetId"], "GetDataGrant DataSetId")
    assert got["DataSetId"] != source_id, "the grant's entitled DataSetId equals its owned source data set id"

    dx.delete_data_grant(DataGrantId=grant_id)
    _until(lambda: _grant_entry(dx, grant_id), lambda e: e is None, "the deleted grant leaving ListDataGrants", budget)
    gone = _refusal(lambda: dx.get_data_grant(DataGrantId=grant_id))
    assert gone == ("ResourceNotFoundException", _MISSING), f"GetDataGrant after delete gave {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
