"""received-data-grant-visible-to-own-receiver-until-deleted."""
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

CHECK = "received-data-grant-visible-to-own-receiver-until-deleted"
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


def _finalized_data_set(ctx, dx) -> str:
    """A data set owning one finalized revision with one imported asset, which a grant requires."""
    ds_id = dx.create_data_set(
        AssetType="S3_SNAPSHOT", Name=ctx.unique_name("dx-rcv-"),
        Description="received grant source", Tags={"check": CHECK},
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    _id(ds_id, "CreateDataSet Id")
    rev_id = _id(dx.create_revision(DataSetId=ds_id, Tags={"check": CHECK})["Id"], "CreateRevision Id")
    body = b"grant source row\n"
    md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
    job = dx.create_job(
        Type="IMPORT_ASSET_FROM_SIGNED_URL",
        Details={"ImportAssetFromSignedUrl": {
            "AssetName": "row.txt", "DataSetId": ds_id, "RevisionId": rev_id, "Md5Hash": md5,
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
    dx.update_revision(DataSetId=ds_id, RevisionId=rev_id, Finalized=True)
    return ds_id


def _received_arns(dx, state: str) -> set[str]:
    pages = dx.get_paginator("list_received_data_grants").paginate(AcceptanceState=[state])
    return {g["Arn"] for page in pages for g in page["DataGrantSummaries"]}


def _until(predicate, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes", "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A grant whose receiver is the caller's own account is listed as received and pending (not as
    accepted), GetReceivedDataGrant agrees with the sender's view, and once deleted it is not found.
    """
    dx = ctx.client("dataexchange")
    ds_id = _finalized_data_set(ctx, dx)
    name = ctx.unique_name("dx-rcv-grant-")
    ends_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=20)
    sent = dx.create_data_grant(
        Name=name, GrantDistributionScope="NONE", ReceiverPrincipal=ctx.account,
        SourceDataSetId=ds_id, EndsAt=ends_at, Description="own receiver", Tags={"check": CHECK},
    )
    grant_id, arn = sent["Id"], sent["Arn"]
    ctx.on_cleanup(_teardown(lambda: dx.delete_data_grant(DataGrantId=grant_id), "ResourceNotFoundException"))
    _id(grant_id, "CreateDataGrant Id")
    assert isinstance(arn, str) and re.fullmatch(
        rf"arn:aws[a-z-]*:dataexchange:{re.escape(ctx.region)}:{ctx.account}:data-grants/{re.escape(grant_id)}", arn
    ), "grant ARN is not arn:<partition>:dataexchange:<region>:<account>:data-grants/<grant id>"

    _until(lambda: arn in _received_arns(dx, _PENDING), "the grant appearing among pending received grants")
    assert arn not in _received_arns(dx, "ACCEPTED"), "an unaccepted grant is listed among ACCEPTED received grants"

    got = dx.get_received_data_grant(DataGrantArn=arn)
    seen = {k: got.get(k) for k in ("Id", "Name", "AcceptanceState", "ReceiverPrincipal", "SenderPrincipal",
                                    "GrantDistributionScope", "Description")}
    want = {"Id": grant_id, "Name": name, "AcceptanceState": _PENDING, "ReceiverPrincipal": ctx.account,
            "SenderPrincipal": ctx.account, "GrantDistributionScope": "NONE", "Description": "own receiver"}
    assert seen == want, f"GetReceivedDataGrant fields differ: got {seen!r}"
    assert "AcceptedAt" not in got, f"a pending grant reports AcceptedAt {got.get('AcceptedAt')!r}"
    assert got["EndsAt"] == sent["EndsAt"], f"receiver sees EndsAt {got['EndsAt']!r}, sender {sent['EndsAt']!r}"

    dx.delete_data_grant(DataGrantId=grant_id)
    _until(lambda: arn not in _received_arns(dx, _PENDING),
           "the deleted grant leaving the received grants")
    code, message = _refusal(lambda: dx.get_received_data_grant(DataGrantArn=arn))
    assert (code, message) == ("ResourceNotFoundException", "The requested resource was not found."), (
        f"GetReceivedDataGrant on the deleted grant gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
