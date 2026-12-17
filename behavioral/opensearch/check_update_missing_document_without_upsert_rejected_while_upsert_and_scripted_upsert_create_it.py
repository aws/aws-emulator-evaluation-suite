"""update-missing-document-without-upsert-rejected-while-upsert-and-scripted-upsert-create-it."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-missing-document-without-upsert-rejected-while-upsert-and-scripted-upsert-create-it"
GROUP = "data-plane"
SERVICES = ["opensearch"]

_INDEX = "tallies"
_SEED = 7
_SCRIPT = {
    "lang": "painless",
    "source": "ctx._source.n += params.d",
    "params": {"d": 1},
}


def _engine_error(payload) -> tuple:
    """(status, error.type, error.reason) of an engine refusal body; raises when it carries none."""
    err = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(err, dict):
        raise AssertionError(f"expected an engine error body, got {payload!r}")
    return payload.get("status"), err.get("type"), err.get("reason")


def _stored(rest, doc_id: str):
    """(HTTP status, body) of a realtime GET of one document."""
    return rest.call("GET", f"/{_INDEX}/_doc/{doc_id}")


def _wait_for(read, done, what: str, ctx, *, floor_s: float = 60.0):
    """Poll ``read()`` until ``done(value)``, backing off from 1 s to 30 s inside the check's time."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 120.0) if left is not None else 1500.0)
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.6, 30.0)


def _domain_gone(osc, name: str, ctx) -> None:
    """Delete the domain, then poll until it reads deleted or not found."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return

    def read():
        try:
            return osc.describe_domain(DomainName=name)["DomainStatus"].get("Deleted")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise

    _wait_for(read, bool, f"deletion of domain {name}", ctx, floor_s=30.0)


def _caller_credentials(ctx) -> Credentials:
    """This run's credentials, from ctx.subprocess_env(), to sign raw HTTP requests with."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


class _Rest:
    """SigV4-signed (service ``es``) JSON calls to one domain's REST endpoint."""

    def __init__(self, ctx, base: str):
        self._ctx = ctx
        self._base = base.rstrip("/")
        self._creds = _caller_credentials(ctx)

    def call(self, method: str, path: str, body=None):
        url = self._base + path
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        signed = AWSRequest(method=method, url=url, data=data, headers=headers)
        SigV4Auth(self._creds, "es", self._ctx.region).add_auth(signed)
        resp = requests.request(method, url, data=data, headers=dict(signed.headers),
                                verify=self._ctx.http_verify, timeout=60)
        try:
            payload = resp.json() if resp.content else {}
        except ValueError:
            payload = {"raw": resp.text[:400]}
        return resp.status_code, payload


def _drop_index(rest: _Rest, index: str) -> None:
    status, body = rest.call("DELETE", f"/{index}")
    gone = isinstance(body.get("error"), dict) and body["error"].get("type") == "index_not_found_exception"
    if status != 200 and not gone:
        raise AssertionError(f"DELETE /{index} answered HTTP {status}: {body!r}")


def _domain(ctx) -> _Rest:
    """Create the smallest single-node domain open only to this account; return its REST client."""
    osc = ctx.client("opensearch")
    account = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name("sim2real-osups-")[:28].rstrip("-")
    assert re.fullmatch(r"[a-z][a-z0-9\-]{2,27}", name), f"domain name {name!r} is not legal"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "es:ESHttp*",
            "Resource": f"arn:aws:es:{ctx.region}:{account}:domain/{name}/*",
        }],
    }
    created = osc.create_domain(
        DomainName=name,
        EngineVersion="OpenSearch_2.19",
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        DomainEndpointOptions={"EnforceHTTPS": True},
        AccessPolicies=json.dumps(policy),
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )["DomainStatus"]
    ctx.on_cleanup(lambda n=name: _domain_gone(osc, n, ctx))
    arn_shape = rf"arn:[a-z-]+:es:{re.escape(ctx.region)}:{account}:domain/{re.escape(name)}"
    assert re.fullmatch(arn_shape, created["ARN"]), f"CreateDomain ARN {created['ARN']!r} has the wrong shape"
    assert created["DomainId"] == f"{account}/{name}", (
        f"CreateDomain DomainId has the wrong shape: {created['DomainId'].split('/')[-1]!r}")

    status = _wait_for(
        lambda: osc.describe_domain(DomainName=name)["DomainStatus"],
        lambda s: s.get("Processing") is False and bool(s.get("Endpoint")),
        f"domain {name} becoming ready with an endpoint", ctx)
    rest = _Rest(ctx, ctx.endpoint_url(status["Endpoint"]))
    # The access policy reaches the endpoint after the domain reports ready; until then it answers 403.
    _wait_for(lambda: rest.call("GET", "/")[0], lambda code: code == 200,
              "the endpoint accepting signed requests", ctx, floor_s=60.0)
    return rest


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A scripted _update of a missing id is refused 404 document_missing_exception; with upsert it
    indexes the upsert document untouched (201 'created'), and scripted_upsert runs the script first.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/supported-operations.html
    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/supported-resources.html
    """
    rest = _domain(ctx)

    status, made = rest.call("PUT", f"/{_INDEX}", {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
        "mappings": {"properties": {"n": {"type": "integer"}}},
    })
    assert status == 200 and made.get("acknowledged") is True, (
        f"PUT /{_INDEX} answered HTTP {status}, expected 200 acknowledged: {made!r}")
    ctx.on_cleanup(lambda: _drop_index(rest, _INDEX))

    # Refusal: a script alone has nothing to run against when the id does not exist.
    plain = "p1"
    status, refused = rest.call("POST", f"/{_INDEX}/_update/{plain}?refresh=true", {"script": _SCRIPT})
    assert status == 404, f"script-only _update of missing {plain!r} answered HTTP {status}, expected 404: {refused!r}"
    got = _engine_error(refused)
    assert got == (404, "document_missing_exception", f"[{plain}]: document missing"), (
        f"script-only _update of a missing id refused with {got!r}, expected "
        f"(404, 'document_missing_exception', '[{plain}]: document missing')")
    status, absent = _stored(rest, plain)
    assert status == 404 and absent.get("found") is False, (
        f"GET {plain!r} after the refused update answered HTTP {status}, expected 404 found=false: {absent!r}")

    # The same request plus an upsert document: the upsert is indexed as is, the script does not run.
    status, ups = rest.call("POST", f"/{_INDEX}/_update/{plain}?refresh=true",
                            {"script": _SCRIPT, "upsert": {"n": _SEED}})
    assert status == 201, f"_update with upsert of missing {plain!r} answered HTTP {status}, expected 201: {ups!r}"
    assert ups.get("result") == "created" and ups.get("_version") == 1, (
        f"_update with upsert answered result {ups.get('result')!r} _version {ups.get('_version')!r}, "
        f"expected 'created' at 1")
    status, doc = _stored(rest, plain)
    assert status == 200 and doc.get("_source") == {"n": _SEED}, (
        f"GET {plain!r} after the upsert answered HTTP {status} source {doc.get('_source')!r}, expected "
        f"{{'n': {_SEED}}}: the upsert document is stored without running the script")

    # Now that the document exists, the identical request runs the script instead.
    status, again = rest.call("POST", f"/{_INDEX}/_update/{plain}?refresh=true",
                              {"script": _SCRIPT, "upsert": {"n": _SEED}})
    assert status == 200 and again.get("result") == "updated" and again.get("_version") == 2, (
        f"repeating the upsert request on the existing {plain!r} answered HTTP {status}: {again!r}, "
        f"expected 200 'updated' at _version 2")
    status, doc = _stored(rest, plain)
    assert status == 200 and doc.get("_source") == {"n": _SEED + 1}, (
        f"GET {plain!r} after the repeat answered HTTP {status} source {doc.get('_source')!r}, "
        f"expected {{'n': {_SEED + 1}}}")

    # scripted_upsert: the script runs on the upsert document before it is indexed.
    scripted = "s1"
    status, sup = rest.call("POST", f"/{_INDEX}/_update/{scripted}?refresh=true",
                            {"scripted_upsert": True, "script": _SCRIPT, "upsert": {"n": _SEED}})
    assert status == 201, f"scripted_upsert of missing {scripted!r} answered HTTP {status}, expected 201: {sup!r}"
    assert sup.get("result") == "created" and sup.get("_version") == 1, (
        f"scripted_upsert answered result {sup.get('result')!r} _version {sup.get('_version')!r}, "
        f"expected 'created' at 1")
    status, doc = _stored(rest, scripted)
    assert status == 200 and doc.get("_source") == {"n": _SEED + 1}, (
        f"GET {scripted!r} after scripted_upsert answered HTTP {status} source {doc.get('_source')!r}, "
        f"expected {{'n': {_SEED + 1}}}: the script must run on the upsert document")

    status, counted = rest.call("GET", f"/{_INDEX}/_count")
    assert status == 200 and counted.get("count") == 2, (
        f"_count answered HTTP {status} {counted!r}, expected exactly the 2 upserted documents")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
