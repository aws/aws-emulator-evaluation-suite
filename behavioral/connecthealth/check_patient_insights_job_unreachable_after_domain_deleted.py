"""patient-insights-job-unreachable-after-domain-deleted."""
from __future__ import annotations

import json
import re
import time

import botocore.auth
import requests
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patient-insights-job-unreachable-after-domain-deleted"
GROUP = "data-plane"
SERVICES = ["connecthealth"]

_BIRTH = "1974-11-09"
_REASON = "Follow up visit"
_DOMAIN_ID = re.compile(r"^(hai-|dom-)[a-z0-9]{16,21}$")
_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _shape(value):
    """The id's character-class outline (letters to a/A, digits to 9), so a mismatch shows no value."""
    return re.sub(r"[A-Z]", "A", re.sub(r"[a-z]", "a", re.sub(r"[0-9]", "9", str(value))))


def _refusal(fn):
    """(code, message) of the ClientError fn raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded with {got!r}")


def _domain_read(ch, domain_id):
    """("OK", status) while GetDomain answers, else the (code, message) it is refused with."""
    try:
        return "OK", ch.get_domain(domainId=domain_id)["status"]
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")


def _domain_ids(ch):
    """Every domain id ListDomains returns, across all pages."""
    return [d["domainId"] for page in ch.get_paginator("list_domains").paginate() for d in page.get("domains", [])]


def _poll(ctx, read, done, what, budget_s=300.0):
    """Read until done(value) holds, within budget_s and the check's remaining time."""
    left = ctx.time_left()
    budget_s = min(budget_s, left - 30.0) if left is not None else budget_s
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _fhir(ctx, hl, method, url, body=None):
    """A SigV4-signed FHIR REST call to the datastore's published endpoint: (status, json)."""
    target = ctx.endpoint_url(url)
    headers = {"Content-Type": "application/fhir+json", "Accept": "application/fhir+json"}
    signed = AWSRequest(method=method, url=target, data=body, headers=headers)
    botocore.auth.SigV4Auth(hl._request_signer._credentials, "healthlake", ctx.region).add_auth(signed)
    resp = requests.request(method, target, data=body, headers=dict(signed.headers), verify=ctx.http_verify, timeout=30)
    return resp.status_code, (resp.json() if resp.content else {})


def _gone_ok(undo, code):
    """Run undo(); only the resource's own not-found code means it is already gone."""
    try:
        undo()
    except ClientError as err:
        if err.response["Error"]["Code"] != code:
            raise


def _empty_and_drop_bucket(s3, bucket):
    keys = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket) for o in page.get("Contents", [])]
    if keys:
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]}).get("Errors")
        if errors:
            raise RuntimeError(f"{len(errors)} object(s) not deleted from the bucket: {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _job_request(domain_id, token, patient_id, endpoint, bucket):
    return {
        "domainId": domain_id,
        "clientToken": token,
        "patientContext": {"patientId": patient_id, "dateOfBirth": _BIRTH, "pronouns": "THEY_THEM"},
        "insightsContext": {"insightsType": "PRE_VISIT"},
        "encounterContext": {"encounterReason": _REASON},
        "userContext": {"role": "CLINICIAN", "userId": "sim2real-clinician", "specialty": "PRIMARY_CARE"},
        "inputDataConfig": {"fhirServer": {"fhirEndpoint": endpoint}},
        "outputDataConfig": {"s3OutputPath": f"s3://{bucket}/insights/"},
    }


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A patient insights job that SUCCEEDED in a domain is no longer readable once the domain is deleted,
    and the same job request against the deleted domain is refused."""
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    hl = ctx.client("healthlake")

    bucket = ctx.unique_name("sim2real-chdel-")
    location = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda: _gone_ok(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    store_name = ctx.unique_name("sim2real-chdel-fhir-")
    store = hl.create_fhir_datastore(
        DatastoreName=store_name, DatastoreTypeVersion="R4", ClientToken=store_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    store_id = store["DatastoreId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: hl.delete_fhir_datastore(DatastoreId=store_id), "ResourceNotFoundException"))
    status = _poll(
        ctx,
        lambda: hl.describe_fhir_datastore(DatastoreId=store_id)["DatastoreProperties"]["DatastoreStatus"],
        lambda s: s != "CREATING",
        "the FHIR datastore did not leave CREATING",
        budget_s=600.0,
    )
    assert status == "ACTIVE", f"expected the FHIR datastore to become ACTIVE, got {status!r}"
    endpoint = store["DatastoreEndpoint"].rstrip("/")

    patient_id = ctx.unique_name("sim2real-pt-")
    patient = {
        "resourceType": "Patient", "id": patient_id, "identifier": [{"value": patient_id}],
        "name": [{"family": "Fixture", "given": ["Avery"]}], "gender": "other", "birthDate": _BIRTH,
    }
    # The datastore's data plane can answer 403 for a short time after it reports ACTIVE.
    put = _poll(
        ctx,
        lambda: _fhir(ctx, hl, "PUT", f"{endpoint}/Patient/{patient_id}", json.dumps(patient).encode()),
        lambda r: r[0] != 403,
        "the FHIR endpoint kept refusing the Patient write",
        budget_s=120.0,
    )
    assert put[0] in (200, 201), f"expected the Patient write to succeed, got {put!r}"
    _poll(
        ctx,
        lambda: _fhir(ctx, hl, "GET", f"{endpoint}/Patient?identifier={patient_id}"),
        lambda r: r[0] == 200 and len(r[1].get("entry", [])) == 1,
        "the seeded Patient did not become searchable",
        budget_s=120.0,
    )

    domain_id = ch.create_domain(name=ctx.unique_name("sim2real-chdel-dom-"), tags={"sim2real": CHECK})["domainId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ch.delete_domain(domainId=domain_id), "ResourceNotFoundException"))
    assert _DOMAIN_ID.fullmatch(domain_id), f"expected domainId to match {_DOMAIN_ID.pattern}, got shape {_shape(domain_id)!r}"

    job_id = ch.start_patient_insights_job(
        **_job_request(domain_id, ctx.unique_name("sim2real-chdel-tok-"), patient_id, endpoint, bucket)
    )["jobId"]
    assert _JOB_ID.fullmatch(job_id), f"expected jobId to match {_JOB_ID.pattern}, got shape {_shape(job_id)!r}"
    job = _poll(
        ctx,
        lambda: ch.get_patient_insights_job(domainId=domain_id, jobId=job_id),
        lambda j: j["jobStatus"] in ("SUCCEEDED", "FAILED"),
        "the patient insights job did not reach a terminal status",
    )
    # Positive control: while its domain exists the job is readable and succeeded.
    assert job["jobStatus"] == "SUCCEEDED", f"expected the job to SUCCEED, got {job['jobStatus']!r}: {job.get('statusDetails')!r}"
    assert job["encounterContext"]["encounterReason"] == _REASON, (
        f"expected the job to carry encounterReason {_REASON!r}, got {job['encounterContext']!r}"
    )

    # Positive control for the listing: the live domain is listed before it is deleted.
    before = _domain_ids(ch)
    assert domain_id in before, f"expected ListDomains to list the live domain; it lists {len(before)} domain(s) without it"

    ch.delete_domain(domainId=domain_id)
    # A domain may still read back as DELETING for a while; wait for GetDomain to refuse it.
    code, message = _poll(
        ctx,
        lambda: _domain_read(ch, domain_id),
        lambda r: r[0] != "OK",
        "GetDomain kept answering for the deleted domain",
    )
    assert code == "ResourceNotFoundException", f"expected GetDomain on the deleted domain to be ResourceNotFoundException, got {code!r}"
    assert message.startswith("Domain not found: ") and message.endswith(domain_id), (
        f"expected the not-found message to name the deleted domain id, got {message!r}"
    )

    for what, call in (
        ("reading its job", lambda: ch.get_patient_insights_job(domainId=domain_id, jobId=job_id)),
        (
            "starting a new job",
            lambda: ch.start_patient_insights_job(
                **_job_request(domain_id, ctx.unique_name("sim2real-chdel-tok-"), patient_id, endpoint, bucket)
            ),
        ),
    ):
        code, message = _refusal(call)
        assert code == "AccessDeniedException", f"expected {what} in the deleted domain to be AccessDeniedException, got {code!r}"
        assert message.startswith("Domain cannot be found") and message.endswith("for this account."), (
            f"expected {what} in the deleted domain to say the domain cannot be found for this account, got {message!r}"
        )

    after = _domain_ids(ch)
    assert domain_id not in after, f"expected ListDomains to omit the deleted domain; it lists {len(after)} domain(s) with it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
