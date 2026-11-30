"""bulk-action-type-item-errors-leave-targets-unchanged-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-action-type-item-errors-leave-targets-unchanged-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

INDEX = "inventory"


def _tls(verify):
    """An SSLContext for ``ctx.http_verify``: a bundle path, True, or False."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _call(ctx, method, url, payload=None, *, ndjson=False):
    """Send one SigV4-signed request to the domain; return (HTTP status, decoded JSON body)."""
    creds = ctx.client("opensearch")._request_signer._credentials.get_frozen_credentials()
    data = None
    headers = {}
    if payload is not None:
        data = payload.encode() if ndjson else json.dumps(payload).encode()
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
    signed = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, "es", ctx.region).add_auth(signed)
    request = urllib.request.Request(url, data=data, method=method, headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(request, timeout=60, context=_tls(ctx.http_verify)) as resp:
            text = resp.read().decode()
            return resp.status, json.loads(text) if text else {}
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"unparsed": text[:300]}


def _lines(*rows) -> str:
    """Newline-delimited JSON with the trailing newline _bulk requires."""
    return "".join(json.dumps(row) + "\n" for row in rows)


def _remove_domain(osc, name: str) -> None:
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s``, cut to the time left less ``reserve_s`` but never under half the time left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _await_endpoint(ctx, osc, name: str) -> str:
    """Poll DescribeDomain, backing off from 2 s, until processing ends with an endpoint."""
    cap_s = 3600.0
    timeout_s = _budget_s(ctx, cap_s, 240.0)
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    status = {}
    while True:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
        if not status.get("Processing") and status.get("Endpoint"):
            return status["Endpoint"]
        if time.monotonic() + pause > deadline:
            state = (
                f"Processing={status.get('Processing')!r}, "
                f"Endpoint present={bool(status.get('Endpoint'))}"
            )
            if timeout_s < cap_s:
                raise TimeoutError(
                    f"domain still provisioning ({state}): the run budget ended first; not graded"
                )
            raise AssertionError(f"domain never finished provisioning: {state}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _await_authorized(ctx, base: str) -> None:
    """The access policy reaches the data plane after the endpoint appears; poll the root."""
    pause = 2.0
    code, body = None, None
    for _ in range(10):
        code, body = _call(ctx, "GET", f"{base}/")
        if code == 200:
            return
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"domain root still answers HTTP {code!r} after the endpoint appeared: {body!r}")


def _item(entry: dict):
    """(action, body) of one _bulk response item."""
    assert len(entry) == 1, f"a _bulk item holds exactly one action key, got {sorted(entry)!r}"
    (action, body), = entry.items()
    return action, body


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """One _bulk request reports a create on a taken id (409), an update and a delete of absent ids
    (404) per item beside their successful neighbours, and the refused items change no document.

    Reference: https://docs.opensearch.org/latest/api-reference/document-apis/bulk/
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-bulkact-")[:28].rstrip("-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:ESHttp*",
            "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        }],
    }
    osc.create_domain(
        DomainName=name,
        EngineVersion="OpenSearch_2.19",
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        DomainEndpointOptions={"EnforceHTTPS": True},
        AccessPolicies=json.dumps(policy),
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _remove_domain(osc, n))

    base = ctx.endpoint_url(_await_endpoint(ctx, osc, name))
    _await_authorized(ctx, base)

    code, made = _call(ctx, "PUT", f"{base}/{INDEX}", {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
        "mappings": {"properties": {"label": {"type": "keyword"}, "qty": {"type": "integer"}}},
    })
    assert code == 200 and made.get("acknowledged") is True, (
        f"creating index {INDEX!r} answered HTTP {code!r}: {made!r}"
    )
    for doc_id, label, qty in (("kept", "original", 1), ("bumped", "counter", 3)):
        code, put = _call(ctx, "PUT", f"{base}/{INDEX}/_doc/{doc_id}?refresh=true",
                          {"label": label, "qty": qty})
        assert code == 201 and put.get("result") == "created", (
            f"seeding {doc_id!r} answered HTTP {code!r}: {put!r}"
        )

    mixed = _lines(
        {"create": {"_index": INDEX, "_id": "kept"}}, {"label": "intruder", "qty": 99},
        {"create": {"_index": INDEX, "_id": "fresh"}}, {"label": "new", "qty": 2},
        {"update": {"_index": INDEX, "_id": "phantom"}}, {"doc": {"qty": 5}},
        {"update": {"_index": INDEX, "_id": "bumped"}}, {"doc": {"qty": 4}},
        {"delete": {"_index": INDEX, "_id": "vanished"}},
    )
    code, bulk = _call(ctx, "POST", f"{base}/_bulk?refresh=true", mixed, ndjson=True)
    assert code == 200, f"a _bulk with failing items still answers HTTP 200, got {code!r}: {bulk!r}"
    assert bulk.get("errors") is True, f"_bulk must set errors=true, got {bulk.get('errors')!r}"
    items = [_item(entry) for entry in bulk["items"]]
    got = [(a, b.get("_id"), b.get("status"), b.get("result"),
            (b.get("error") or {}).get("type"), (b.get("error") or {}).get("reason"))
           for a, b in items]
    want = [
        ("create", "kept", 409, None, "version_conflict_engine_exception",
         "[kept]: version conflict, document already exists (current version [1])"),
        ("create", "fresh", 201, "created", None, None),
        ("update", "phantom", 404, None, "document_missing_exception",
         "[phantom]: document missing"),
        ("update", "bumped", 200, "updated", None, None),
        ("delete", "vanished", 404, "not_found", None, None),
    ]
    assert got == want, f"_bulk items in request order: expected {want!r}, got {got!r}"

    # Independent reads: the refused create left the seeded document as it was, the refused
    # update did not upsert, and the neighbours that succeeded wrote their values.
    code, kept = _call(ctx, "GET", f"{base}/{INDEX}/_doc/kept")
    assert code == 200 and kept.get("_version") == 1 and kept.get("_source") == {
        "label": "original", "qty": 1}, f"the refused create changed 'kept': HTTP {code!r} {kept!r}"
    code, phantom = _call(ctx, "GET", f"{base}/{INDEX}/_doc/phantom")
    assert code == 404 and phantom.get("found") is False, (
        f"the refused update created 'phantom': HTTP {code!r} {phantom!r}"
    )
    code, bumped = _call(ctx, "GET", f"{base}/{INDEX}/_doc/bumped")
    assert code == 200 and bumped.get("_version") == 2 and bumped.get("_source") == {
        "label": "counter", "qty": 4}, f"the partial update was not merged: HTTP {code!r} {bumped!r}"
    code, counted = _call(ctx, "GET", f"{base}/{INDEX}/_count")
    assert code == 200 and counted.get("count") == 3, (
        f"three documents (kept, bumped, fresh) should exist, _count answered {code!r} {counted!r}"
    )

    # The same targets accept the legal neighbour of each refused action.
    repaired = _lines(
        {"index": {"_index": INDEX, "_id": "kept"}}, {"label": "replaced", "qty": 9},
        {"update": {"_index": INDEX, "_id": "phantom"}}, {"doc": {"qty": 5}, "doc_as_upsert": True},
    )
    code, bulk = _call(ctx, "POST", f"{base}/_bulk?refresh=true", repaired, ndjson=True)
    assert code == 200 and bulk.get("errors") is False, (
        f"_bulk of index and upsert must report no errors: HTTP {code!r} {bulk!r}"
    )
    got = [(a, b.get("_id"), b.get("status"), b.get("result"))
           for a, b in (_item(entry) for entry in bulk["items"])]
    want = [("index", "kept", 200, "updated"), ("update", "phantom", 201, "created")]
    assert got == want, f"repair _bulk items: expected {want!r}, got {got!r}"

    code, kept = _call(ctx, "GET", f"{base}/{INDEX}/_doc/kept")
    assert code == 200 and kept.get("_version") == 2 and kept.get("_source") == {
        "label": "replaced", "qty": 9}, f"index did not overwrite 'kept': HTTP {code!r} {kept!r}"
    code, phantom = _call(ctx, "GET", f"{base}/{INDEX}/_doc/phantom")
    assert code == 200 and phantom.get("_source") == {"qty": 5}, (
        f"the upsert did not create 'phantom' from its doc: HTTP {code!r} {phantom!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
