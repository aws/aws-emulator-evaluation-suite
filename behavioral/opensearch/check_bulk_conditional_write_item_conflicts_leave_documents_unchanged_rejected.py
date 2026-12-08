"""bulk-conditional-write-item-conflicts-leave-documents-unchanged-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-conditional-write-item-conflicts-leave-documents-unchanged-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

LEDGER = "ledger"


def _ssl_context(verify) -> ssl.SSLContext:
    """TLS settings matching ``ctx.http_verify`` (a CA bundle path, True or False)."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _domain_request(ctx, method: str, url: str, body: bytes | None = None,
                    content_type: str = "application/json"):
    """One SigV4 ('es') request to the domain; returns (status, parsed JSON answer).

    A connection that never yields an HTTP answer comes back as status None with its reason.
    """
    frozen = ctx.client("opensearch")._request_signer._credentials.get_frozen_credentials()
    headers = {"Content-Type": content_type} if body is not None else {}
    prepared = AWSRequest(method=method, url=url, data=body, headers=headers)
    SigV4Auth(frozen, "es", ctx.region).add_auth(prepared)
    outgoing = urllib.request.Request(url, data=body, method=method,
                                      headers=dict(prepared.headers.items()))
    try:
        with urllib.request.urlopen(outgoing, timeout=60,
                                    context=_ssl_context(ctx.http_verify)) as answer:
            status, raw = answer.status, answer.read().decode()
    except urllib.error.HTTPError as refused:
        status, raw = refused.code, refused.read().decode(errors="replace")
    except (urllib.error.URLError, TimeoutError, ConnectionError) as unreachable:
        return None, {"connection_error": f"{method} {urllib.parse.urlsplit(url).path}: "
                                          f"{getattr(unreachable, 'reason', unreachable)}"}
    try:
        return status, (json.loads(raw) if raw else {})
    except ValueError:
        return status, {"non_json_body": raw[:300]}


def _json(ctx, method: str, url: str, doc: dict | None = None):
    payload = None if doc is None else json.dumps(doc).encode()
    return _domain_request(ctx, method, url, payload)


def _ndjson(ctx, url: str, *rows: dict):
    """POST rows as newline-delimited JSON, ending in the newline _bulk insists on."""
    payload = "".join(json.dumps(row) + "\n" for row in rows).encode()
    return _domain_request(ctx, "POST", url, payload, "application/x-ndjson")


def _delete_domain(osc, name: str) -> None:
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_budget(ctx, ceiling_s: float, keep_s: float) -> float:
    """``ceiling_s`` bounded by the run's remaining time, keeping ``keep_s`` for the rest."""
    left = ctx.time_left()
    if left is None:
        return ceiling_s
    return max(1.0, min(ceiling_s, max(left - keep_s, left / 2)))


def _domain_endpoint(ctx, osc, name: str) -> str:
    """DescribeDomain, polled with backoff from 2 s, until the domain is idle with an endpoint."""
    deadline = time.monotonic() + _wait_budget(ctx, 3600.0, 300.0)
    pause = 2.0
    while True:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Endpoint") and not status.get("Processing"):
            return status["Endpoint"]
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"domain did not become ready: Processing={status.get('Processing')!r}, "
                f"endpoint published={bool(status.get('Endpoint'))}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _until_root_answers(ctx, base: str) -> None:
    """The access policy can lag the endpoint; read the root until it answers 200."""
    pause = 2.0
    seen = None
    for _ in range(10):
        seen = _json(ctx, "GET", f"{base}/")
        if seen[0] == 200:
            return
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"the domain root kept refusing signed reads: {seen!r}")


def _write_doc(ctx, base: str, doc_id: str, source: dict, want: tuple[int, str]):
    """PUT one document and return its (_seq_no, _primary_term), shape-checked."""
    code, put = _json(ctx, "PUT", f"{base}/{LEDGER}/_doc/{doc_id}", source)
    assert (code, put.get("result")) == want, (
        f"writing {doc_id!r} answered HTTP {code!r}: {put!r}"
    )
    seq, term = put.get("_seq_no"), put.get("_primary_term")
    assert isinstance(seq, int) and seq >= 0 and isinstance(term, int) and term >= 1, (
        f"write of {doc_id!r} returned _seq_no={seq!r}, _primary_term={term!r}"
    )
    return seq, term


def _conflict(doc_id: str, found: bool) -> re.Pattern:
    """The reason template of a sequence-number conflict on ``doc_id``, its numbers masked."""
    head = (rf"\[{re.escape(doc_id)}\]: version conflict, "
            rf"required seqNo \[\d+\], primary term \[\d+\]\.")
    if not found:
        return re.compile(rf"{head} but no document was found")
    return re.compile(rf"{head} current document has seqNo \[\d+\] and primary term \[\d+\]")


def _outcomes(bulk: dict) -> list:
    """Per item, in request order: (action, _id, status, result, error type, error reason)."""
    rows = []
    for entry in bulk.get("items", []):
        assert len(entry) == 1, f"a _bulk item names one action, got {sorted(entry)!r}"
        ((action, item),) = entry.items()
        err = item.get("error") or {}
        rows.append((action, item.get("_id"), item.get("status"), item.get("result"),
                     err.get("type"), err.get("reason")))
    return rows


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A _bulk item whose if_seq_no or if_primary_term no longer matches answers 409 on its own
    while its current-sequence neighbours apply; the conflicting items change no document.

    Reference: https://docs.opensearch.org/latest/api-reference/document-apis/bulk/
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name()
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:ESHttp*",
            "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        }],
    }
    made = osc.create_domain(
        DomainName=name,
        EngineVersion="OpenSearch_2.19",
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        DomainEndpointOptions={"EnforceHTTPS": True},
        AccessPolicies=json.dumps(access),
    )
    ctx.on_cleanup(lambda n=name: _delete_domain(osc, n))
    arn = made["DomainStatus"]["ARN"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:es:{ctx.region}:{ctx.account}:domain/{name}", arn), (
        f"CreateDomain returned an ARN of unexpected shape for {name!r}"
    )

    base = ctx.endpoint_url(_domain_endpoint(ctx, osc, name))
    _until_root_answers(ctx, base)

    code, opened = _json(ctx, "PUT", f"{base}/{LEDGER}", {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
        "mappings": {"properties": {"owner": {"type": "keyword"}, "amount": {"type": "long"}}},
    })
    assert code == 200 and opened.get("acknowledged") is True, (
        f"creating index {LEDGER!r} answered HTTP {code!r}: {opened!r}"
    )

    stale_seq, term = _write_doc(ctx, base, "alpha", {"owner": "ana", "amount": 10},
                                   (201, "created"))
    beta_seq, _ = _write_doc(ctx, base, "beta", {"owner": "ben", "amount": 20}, (201, "created"))
    gamma_seq, _ = _write_doc(ctx, base, "gamma", {"owner": "gia", "amount": 30}, (201, "created"))
    alpha_seq, alpha_term = _write_doc(ctx, base, "alpha", {"owner": "ana", "amount": 11},
                                         (200, "updated"))
    assert alpha_seq > stale_seq and alpha_term == term, (
        f"rewriting 'alpha' moved it from seqNo {stale_seq} term {term} "
        f"to seqNo {alpha_seq} term {alpha_term}"
    )
    current = (alpha_seq, alpha_term)

    code, bulk = _ndjson(
        ctx, f"{base}/_bulk?refresh=true",
        {"index": {"_index": LEDGER, "_id": "alpha", "if_seq_no": stale_seq,
                   "if_primary_term": term}},
        {"owner": "mallory", "amount": 0},
        {"index": {"_index": LEDGER, "_id": "alpha", "if_seq_no": alpha_seq,
                   "if_primary_term": term + 1}},
        {"owner": "mallory", "amount": 1},
        {"delete": {"_index": LEDGER, "_id": "alpha", "if_seq_no": stale_seq,
                    "if_primary_term": term}},
        {"index": {"_index": LEDGER, "_id": "absent", "if_seq_no": 0, "if_primary_term": term}},
        {"owner": "nobody", "amount": 5},
        {"index": {"_index": LEDGER, "_id": "beta", "if_seq_no": beta_seq,
                   "if_primary_term": term}},
        {"owner": "ben", "amount": 21},
        {"delete": {"_index": LEDGER, "_id": "gamma", "if_seq_no": gamma_seq,
                    "if_primary_term": term}},
    )
    assert code == 200, f"_bulk with conflicting items still answers HTTP 200, got {code!r}: {bulk!r}"
    assert bulk.get("errors") is True, f"_bulk must report errors=true, got {bulk.get('errors')!r}"
    clash = "version_conflict_engine_exception"
    want = [
        ("index", "alpha", 409, None, clash),
        ("index", "alpha", 409, None, clash),
        ("delete", "alpha", 409, None, clash),
        ("index", "absent", 409, None, clash),
        ("index", "beta", 200, "updated", None),
        ("delete", "gamma", 200, "deleted", None),
    ]
    got = _outcomes(bulk)
    assert [row[:5] for row in got] == want, (
        f"_bulk items in request order: expected {want!r}, got {[row[:5] for row in got]!r}"
    )
    reasons = [_conflict("alpha", True)] * 3 + [_conflict("absent", False)]
    for position, (template, row) in enumerate(zip(reasons, got)):
        assert isinstance(row[5], str) and template.fullmatch(row[5]), (
            f"item {position} reason should match {template.pattern!r}, got {row[5]!r}"
        )
    assert [row[5] for row in got[4:]] == [None, None], (
        f"the applied items carry no error reason, got {[row[5] for row in got[4:]]!r}"
    )

    # Independent reads: every conflicting item left its target as it was.
    code, alpha = _json(ctx, "GET", f"{base}/{LEDGER}/_doc/alpha")
    assert code == 200 and alpha.get("_source") == {"owner": "ana", "amount": 11} and (
        alpha.get("_seq_no"), alpha.get("_primary_term")) == current, (
        f"conflicting items changed 'alpha': HTTP {code!r} {alpha!r}"
    )
    code, absent = _json(ctx, "GET", f"{base}/{LEDGER}/_doc/absent")
    assert code == 404 and absent.get("found") is False, (
        f"the conditional index created 'absent': HTTP {code!r} {absent!r}"
    )
    code, beta = _json(ctx, "GET", f"{base}/{LEDGER}/_doc/beta")
    assert code == 200 and beta.get("_source") == {"owner": "ben", "amount": 21} and (
        beta.get("_seq_no", -1) > beta_seq), f"the matching index missed 'beta': {code!r} {beta!r}"
    code, gamma = _json(ctx, "GET", f"{base}/{LEDGER}/_doc/gamma")
    assert code == 404 and gamma.get("found") is False, (
        f"the matching delete left 'gamma': HTTP {code!r} {gamma!r}"
    )
    code, tally = _json(ctx, "GET", f"{base}/{LEDGER}/_count")
    assert code == 200 and tally.get("count") == 2, (
        f"alpha and beta alone should remain, _count answered HTTP {code!r}: {tally!r}"
    )

    # The legal neighbour: the same index item carrying alpha's current sequence number applies.
    code, retry = _ndjson(
        ctx, f"{base}/_bulk?refresh=true",
        {"index": {"_index": LEDGER, "_id": "alpha", "if_seq_no": alpha_seq,
                   "if_primary_term": alpha_term}},
        {"owner": "ana", "amount": 12},
    )
    assert code == 200 and retry.get("errors") is False, (
        f"_bulk with the current sequence number must report no errors: HTTP {code!r} {retry!r}"
    )
    got = [row[:4] for row in _outcomes(retry)]
    assert got == [("index", "alpha", 200, "updated")], f"retried item answered {got!r}"
    code, alpha = _json(ctx, "GET", f"{base}/{LEDGER}/_doc/alpha")
    assert code == 200 and alpha.get("_source") == {"owner": "ana", "amount": 12} and (
        alpha.get("_seq_no", -1) > alpha_seq), (
        f"the matching write did not replace 'alpha': HTTP {code!r} {alpha!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
