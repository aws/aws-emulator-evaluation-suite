"""patient-insights-job-scoped-to-its-domain."""
from __future__ import annotations

import json
import re
import time

import botocore.auth
import requests
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patient-insights-job-scoped-to-its-domain"
GROUP = "data-plane"
SERVICES = ["connecthealth"]

_DOB = "1962-06-21"
_DOMAIN_ID = re.compile(r"^(hai-|dom-)[a-z0-9]{16,21}$")
_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _shape(value):
    """The id's character-class outline (letters to a/A, digits to 9), so a mismatch shows no value."""
    return re.sub(r"[A-Z]", "A", re.sub(r"[a-z]", "a", re.sub(r"[0-9]", "9", str(value))))


def _refused(fn):
    """The (code, message) fn is refused with; a success raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {out!r}")


def _await(ctx, read, ok, label, budget_s=300.0):
    """Poll read() every 2 s until ok(result), bounded by budget_s and the check's time left."""
    remaining = ctx.time_left()
    if remaining is not None:
        budget_s = min(budget_s, remaining - 30.0)
    stop = time.monotonic() + budget_s
    while True:
        result = read()
        if ok(result):
            return result
        if time.monotonic() > stop:
            raise AssertionError(f"{label} after {budget_s:.0f}s; last answer {result!r}")
        time.sleep(2.0)


def _fhir_call(ctx, hl, method, url, payload=None):
    """Signed FHIR REST request to the datastore endpoint AWS published; returns (status, body)."""
    url = ctx.endpoint_url(url)
    hdrs = {"Content-Type": "application/fhir+json", "Accept": "application/fhir+json"}
    req = AWSRequest(method=method, url=url, data=payload, headers=hdrs)
    botocore.auth.SigV4Auth(hl._request_signer._credentials, "healthlake", ctx.region).add_auth(req)
    resp = requests.request(method, url, data=payload, headers=dict(req.headers), verify=ctx.http_verify, timeout=30)
    return resp.status_code, (resp.json() if resp.content else {})


def _absent_ok(undo, not_found):
    """Run undo(); swallow only the resource's own not-found code."""
    try:
        undo()
    except ClientError as err:
        if err.response["Error"]["Code"] != not_found:
            raise


def _remove_bucket(s3, bucket):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    keys = [item["Key"] for page in pages for item in page.get("Contents", [])]
    if keys:
        failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]}).get("Errors")
        if failed:
            raise RuntimeError(f"bucket still holds {len(failed)} object(s): {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A patient insights job is read only through the domain that started it: a second live domain of
    the same account reads its own job but is refused ResourceNotFoundException for the other's jobId."""
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    hl = ctx.client("healthlake")

    bucket = ctx.unique_name("sim2real-chscope-")
    placement = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _absent_ok(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    ds_name = ctx.unique_name("sim2real-chscope-fhir-")
    ds = hl.create_fhir_datastore(
        DatastoreName=ds_name, DatastoreTypeVersion="R4", ClientToken=ds_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ds_id = ds["DatastoreId"]
    ctx.on_cleanup(lambda: _absent_ok(lambda: hl.delete_fhir_datastore(DatastoreId=ds_id), "ResourceNotFoundException"))
    ds_status = _await(
        ctx,
        lambda: hl.describe_fhir_datastore(DatastoreId=ds_id)["DatastoreProperties"]["DatastoreStatus"],
        lambda s: s != "CREATING",
        "the FHIR datastore stayed CREATING",
        budget_s=600.0,
    )
    assert ds_status == "ACTIVE", f"expected the FHIR datastore ACTIVE, got {ds_status!r}"
    fhir = ds["DatastoreEndpoint"].rstrip("/")

    pid = ctx.unique_name("sim2real-chscope-pt-")
    resource = {
        "resourceType": "Patient", "id": pid, "identifier": [{"value": pid}],
        "name": [{"family": "Example", "given": ["Rowan"]}], "gender": "unknown", "birthDate": _DOB,
    }
    # A freshly ACTIVE datastore may still answer its data plane with 403 for a moment.
    wrote = _await(
        ctx,
        lambda: _fhir_call(ctx, hl, "PUT", f"{fhir}/Patient/{pid}", json.dumps(resource).encode()),
        lambda r: r[0] != 403,
        "the Patient write was still refused",
        budget_s=120.0,
    )
    assert wrote[0] in (200, 201), f"expected the Patient write to be accepted, got {wrote!r}"
    _await(
        ctx,
        lambda: _fhir_call(ctx, hl, "GET", f"{fhir}/Patient?identifier={pid}"),
        lambda r: r[0] == 200 and len(r[1].get("entry", [])) == 1,
        "the Patient was not yet found by identifier",
        budget_s=120.0,
    )

    owner = ch.create_domain(name=ctx.unique_name("sim2real-chscope-a-"), tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(lambda: _absent_ok(lambda: ch.delete_domain(domainId=owner), "ResourceNotFoundException"))
    other = ch.create_domain(name=ctx.unique_name("sim2real-chscope-b-"), tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(lambda: _absent_ok(lambda: ch.delete_domain(domainId=other), "ResourceNotFoundException"))
    for label, did in (("first", owner), ("second", other)):
        assert _DOMAIN_ID.fullmatch(did), f"expected the {label} domainId to match {_DOMAIN_ID.pattern}, got shape {_shape(did)!r}"

    def _start(domain, reason, folder):
        return ch.start_patient_insights_job(
            domainId=domain,
            clientToken=ctx.unique_name("sim2real-chscope-tok-"),
            patientContext={"patientId": pid, "dateOfBirth": _DOB, "pronouns": "HE_HIM"},
            insightsContext={"insightsType": "PRE_VISIT"},
            encounterContext={"encounterReason": reason},
            userContext={"role": "CLINICIAN", "userId": "sim2real-provider", "specialty": "PRIMARY_CARE"},
            inputDataConfig={"fhirServer": {"fhirEndpoint": fhir}},
            outputDataConfig={"s3OutputPath": f"s3://{bucket}/{folder}/"},
        )

    # Each domain starts a job of its own, so both are live and serve lookups for their own jobs.
    started = _start(owner, "Medication review", "out-a")
    job_id = started["jobId"]
    sibling_job = _start(other, "Annual check", "out-b")["jobId"]
    for label, jid in (("first", job_id), ("second", sibling_job)):
        assert _JOB_ID.fullmatch(jid), f"expected the {label} jobId to match {_JOB_ID.pattern}, got shape {_shape(jid)!r}"

    for domain, jid in ((owner, job_id), (other, sibling_job)):
        final = _await(
            ctx,
            lambda domain=domain, jid=jid: ch.get_patient_insights_job(domainId=domain, jobId=jid),
            lambda j: j["jobStatus"] in ("SUCCEEDED", "FAILED"),
            "the job had not finished",
        )
        assert final["jobStatus"] == "SUCCEEDED", f"expected SUCCEEDED, got {final['jobStatus']!r}: {final.get('statusDetails')!r}"
    owner_arn = f"arn:aws:health-agent:{ctx.region}:{ctx.account}:domain/{owner}/patient-insights-job/{job_id}"
    assert started["jobArn"] == owner_arn, f"expected the job ARN under its own domain, got one of {len(started['jobArn'])} chars"

    # Positive control: the second domain is live and reads its own job.
    other_domain = ch.get_domain(domainId=other)
    assert (other_domain["domainId"], other_domain["status"]) == (other, "ACTIVE"), (
        f"expected the second domain to read back ACTIVE, got status {other_domain['status']!r}"
    )
    own = ch.get_patient_insights_job(domainId=other, jobId=sibling_job)
    assert (own["jobId"], own["jobStatus"]) == (sibling_job, "SUCCEEDED"), (
        f"expected the second domain to read its own SUCCEEDED job, got {own['jobStatus']!r}"
    )

    # Neither domain reads the other's job id.
    for asking, jid in ((other, job_id), (owner, sibling_job)):
        code, message = _refused(lambda asking=asking, jid=jid: ch.get_patient_insights_job(domainId=asking, jobId=jid))
        assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException from the asking domain, got {code!r}"
        assert message.startswith("Job arn:aws:health-agent:") and message.endswith(" does not exist."), (
            f"expected a 'Job <arn> does not exist.' message, got {message!r}"
        )
        assert f":domain/{asking}/patient-insights-job/{jid}" in message, (
            f"expected the not-found message to name the job under the asking domain, got {message!r}"
        )

    # The refused lookups changed nothing: the owning domain still reads the finished job.
    again = ch.get_patient_insights_job(domainId=owner, jobId=job_id)
    assert (again["jobId"], again["jobStatus"]) == (job_id, "SUCCEEDED"), (
        f"expected the owning domain to still read the SUCCEEDED job, got {again['jobStatus']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
