"""start-patient-insights-job-missing-output-bucket-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

import botocore.auth
import botocore.credentials
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-patient-insights-job-missing-output-bucket-rejected"
GROUP = "error-semantics"
SERVICES = ["connecthealth"]

# Datastore provisioning and deletion, and a job's run to a terminal status, each take minutes.
_WAIT_S = 900.0
_DONE = ("SUCCEEDED", "FAILED")
_BIRTH = "1978-03-09"
# A fresh datastore and Patient can be invisible to the job service for a short while.
_NOT_READY = (
    "Patient could not be found in datastore.",
    "Service was not able to retrieve patient data from the HealthLake datastore. "
    "Please ensure that you have the required IAM permissions.",
)


def _until(cond, budget_s: float, what: str) -> None:
    """Re-evaluate cond() every 2 s until it is true; raise TimeoutError naming what once budget_s ends."""
    stop = time.monotonic() + budget_s
    while not cond():
        if time.monotonic() >= stop:
            raise TimeoutError(f"{what} did not happen within {budget_s:.0f} s")
        time.sleep(2)


def _absent(call) -> bool:
    """True when call() answers ResourceNotFoundException; any other error propagates."""
    try:
        call()
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _refused(call) -> tuple:
    """(code, message) of the ClientError call() raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {out!r}")


def _fhir(ctx, method: str, url: str, payload: bytes | None = None) -> tuple:
    """A SigV4-signed FHIR REST call to the HealthLake endpoint; returns (status, parsed body)."""
    env = ctx.subprocess_env()
    creds = botocore.credentials.Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    req = AWSRequest(method=method, url=url, data=payload,
                     headers={"Content-Type": "application/fhir+json", "Accept": "application/fhir+json"})
    botocore.auth.SigV4Auth(creds, "healthlake", ctx.region).add_auth(req)
    target, extra = ctx.endpoint_route(url)
    http = urllib.request.Request(target, data=payload, headers={**dict(req.headers), **extra}, method=method)
    try:
        with urllib.request.urlopen(http, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(errors="replace")[:300]


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-chob-")
    # us-east-1 is named because S3 refuses a LocationConstraint for that Region itself.
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **where)

    def _empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                left = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if left:
                    raise RuntimeError(f"{len(left)} object(s) could not be deleted: {left[:3]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key="referral.json", Body=b'{"resourceType":"Bundle","type":"collection","entry":[]}')
    return name


def _make_datastore(ctx, hl) -> tuple:
    made = hl.create_fhir_datastore(
        DatastoreName=ctx.unique_name("sim2real-chob-"), DatastoreTypeVersion="R4",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    store_id = made["DatastoreId"]

    def _status():
        return hl.describe_fhir_datastore(DatastoreId=store_id)["DatastoreProperties"]["DatastoreStatus"]

    def _retire():
        _until(lambda: _status() != "CREATING", _WAIT_S, f"datastore {store_id} leaving CREATING")
        if _status() != "DELETED":
            hl.delete_fhir_datastore(DatastoreId=store_id)
        _until(lambda: _absent(_status) or _status() == "DELETED", _WAIT_S, f"datastore {store_id} deletion")

    ctx.on_cleanup(_retire)

    def _ready():
        st = _status()
        if st not in ("CREATING", "ACTIVE"):
            raise AssertionError(f"expected the datastore to become ACTIVE, it reached {st!r}")
        return st == "ACTIVE"

    _until(_ready, _WAIT_S, f"datastore {store_id} becoming ACTIVE")
    return store_id, made["DatastoreEndpoint"]


def _seed_patient(ctx, endpoint: str, patient: str) -> None:
    doc = {"resourceType": "Patient", "id": patient, "identifier": [{"value": patient}],
           "name": [{"family": "Roe", "given": ["Alex"]}], "gender": "other", "birthDate": _BIRTH}
    url = f"{endpoint.rstrip('/')}/Patient/{patient}"
    # A just-ACTIVE datastore can answer 403 "Could not find specified datastore" for a short while.
    for attempt in range(10):
        status, body = _fhir(ctx, "PUT", url, json.dumps(doc).encode())
        if status != 403:
            break
        time.sleep(min(2 ** attempt, 20))
    assert status in (200, 201), f"expected the Patient PUT to answer 200 or 201, got {status}: {body!r}"


def _make_domain(ctx, ch) -> str:
    domain_id = ch.create_domain(name=ctx.unique_name("sim2real-chob-"), tags={"sim2real": CHECK})["domainId"]

    def _retire():
        if _absent(lambda: ch.delete_domain(domainId=domain_id)):
            return
        _until(lambda: _absent(lambda: ch.get_domain(domainId=domain_id))
               or ch.get_domain(domainId=domain_id)["status"] == "DELETED", _WAIT_S, f"domain {domain_id} deletion")

    ctx.on_cleanup(_retire)
    return domain_id


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """StartPatientInsightsJob refuses an s3OutputPath in a bucket that does not exist with ValidationException
    "S3 resource not found.", and the same request with the token kept and only the output path moved to
    an existing bucket starts a job that delivers its summary there."""
    ch = ctx.client("connecthealth")
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    _, endpoint = _make_datastore(ctx, ctx.client("healthlake"))
    patient = ctx.unique_name("sim2real-pt-")
    _seed_patient(ctx, endpoint, patient)
    domain_id = _make_domain(ctx, ch)

    started: list = []
    # Registered last so it runs first: jobs cannot be stopped, so they end before their inputs go.
    ctx.on_cleanup(lambda: [
        _until(lambda j=j: ch.get_patient_insights_job(domainId=domain_id, jobId=j)["jobStatus"] in _DONE,
               _WAIT_S, f"job {j} reaching a terminal status")
        for j in list(started)
    ])

    def request(token: str, out_bucket: str) -> dict:
        return {
            "domainId": domain_id,
            "clientToken": token,
            "patientContext": {"patientId": patient, "dateOfBirth": _BIRTH, "pronouns": "HE_HIM"},
            "insightsContext": {"insightsType": "PRE_VISIT"},
            "encounterContext": {"encounterReason": "Diabetes management"},
            "userContext": {"role": "CLINICIAN", "userId": "clinician-d", "specialty": "PRIMARY_CARE"},
            "inputDataConfig": {"fhirServer": {"fhirEndpoint": endpoint},
                                "s3Sources": [{"uri": f"s3://{bucket}/referral.json"}]},
            "outputDataConfig": {"s3OutputPath": f"s3://{out_bucket}/summaries/"},
        }

    # Positive control: an existing output bucket is accepted.
    control = None
    for attempt in range(10):
        try:
            control = ch.start_patient_insights_job(**request(ctx.unique_name("sim2real-tok-"), bucket))
            break
        except ClientError as err:
            if err.response["Error"].get("Message") not in _NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    started.append(control["jobId"])

    # Break one thing: the output path names a bucket that was never created.
    missing = ctx.unique_name("sim2real-chob-none-")
    token = ctx.unique_name("sim2real-tok-")
    got = _refused(lambda: ch.start_patient_insights_job(**request(token, missing)))
    assert got == ("ValidationException", "S3 resource not found."), (
        f"expected ValidationException 'S3 resource not found.', got {got!r}"
    )

    # Restore: the refused token was not consumed, and the corrected request starts a job of its own.
    retried = ch.start_patient_insights_job(**request(token, bucket))
    started.append(retried["jobId"])
    assert retried["jobId"] != control["jobId"], (
        f"expected the corrected request to start its own job, got the control's jobId {retried['jobId']!r}"
    )
    final: dict = {}

    def _finished() -> bool:
        final.update(ch.get_patient_insights_job(domainId=domain_id, jobId=retried["jobId"]))
        return final["jobStatus"] in _DONE

    _until(_finished, _WAIT_S, "the corrected job reaching a terminal status")
    assert final["jobStatus"] == "SUCCEEDED", (
        f"expected the corrected job to succeed, got {final['jobStatus']!r} ({final.get('statusDetails')!r})"
    )
    assert final["outputDataConfig"]["s3OutputPath"] == f"s3://{bucket}/summaries/", (
        f"expected the job to record the existing bucket's path, got {final['outputDataConfig']!r}"
    )
    key = final["insightsOutput"]["uri"].split(f"s3://{bucket}/", 1)[-1]
    assert key.startswith("summaries/"), f"expected the summary under summaries/, got {final['insightsOutput']!r}"
    size = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
    assert size > 0, f"expected a non-empty summary object, got {size} bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
