"""osc-enforce-https-domain-refuses-unsigned-https-requests-and-serves-signed-ones."""
from __future__ import annotations

import json
import random
import ssl
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import EnvProvider, SharedCredentialProvider
from botocore.exceptions import ClientError

CHECK = "osc-enforce-https-domain-refuses-unsigned-https-requests-and-serves-signed-ones"
GROUP = 'data-plane'
SERVICES = ['opensearch']

# ===== plumbing (self-contained) =====

ENGINE_VERSION = "OpenSearch_2.11"
# Two t3.small.search data nodes, no dedicated cluster manager nodes, no zone awareness, minimum gp3 volume, public
# endpoint with HTTPS enforced. Domains bill per node-hour, so teardown is registered BEFORE create.
CLUSTER_CONFIG = {
    "InstanceType": "t3.small.search",
    "InstanceCount": 2,
    "DedicatedMasterEnabled": False,
    "ZoneAwarenessEnabled": False,
}
EBS_OPTIONS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
ENDPOINT_OPTIONS = {"EnforceHTTPS": True, "TLSSecurityPolicy": "Policy-Min-TLS-1-2-2019-07"}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")

# An endpoint data-plane FAIL marker: a domain endpoint the target published and then failed to
# answer on is scored as a fidelity fail, never folded silently into an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _delete_domain_quietly(osc, domain_name: str) -> None:
    """Idempotent teardown: tolerate a domain that was never created, raise on anything else so a
    leaked 24x7 cluster is visible in the run log."""
    try:
        osc.delete_domain(DomainName=domain_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _account_access_policy(ctx, domain_name: str) -> str:
    """Resource-based policy letting this account's principals use the data plane."""
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
            "Action": "es:*",
            "Resource": f"arn:aws:es:{ctx.region}:{account_id}:domain/{domain_name}/*",
        }],
    })


def _create_domain(ctx, *, scenario: str) -> str:
    """Create the two-node HTTPS-enforced domain, cleanup registered BEFORE the create call."""
    osc = ctx.client("opensearch")
    domain_name = ctx.unique_name("sim2real-behav-os-")[:28].rstrip("-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    kwargs = dict(
        DomainName=domain_name,
        EngineVersion=ENGINE_VERSION,
        ClusterConfig=dict(CLUSTER_CONFIG),
        EBSOptions=dict(EBS_OPTIONS),
        DomainEndpointOptions=dict(ENDPOINT_OPTIONS),
        AccessPolicies=_account_access_policy(ctx, domain_name),
        TagList=[{"Key": "sim2real", "Value": scenario}],
    )
    # CreateDomain is aggressively rate limited per account: jitter, then back off on throttling.
    for attempt in range(12):
        time.sleep(random.uniform(0, 20.0) if attempt == 0 else 6.0 * (1 + attempt) + random.uniform(0, 6.0))
        try:
            osc.create_domain(**kwargs)
            return domain_name
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
    raise AssertionError("CreateDomain still throttled after 12 attempts")


def _wait_searchable(ctx, domain_name: str, timeout_s: float = 1350.0) -> str:
    """Poll to Processing=False AND a published Endpoint; never a bare sleep."""
    osc = ctx.client("opensearch")
    budget = timeout_s
    deadline = time.monotonic() + budget
    last: dict = {}
    while time.monotonic() < deadline:
        last = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
        if last.get("Processing") is False and last.get("Endpoint"):
            return last["Endpoint"]
        time.sleep(2.0)
    raise AssertionError(
        f"domain {domain_name} did not publish a searchable endpoint within {budget}s "
        f"(Processing={last.get('Processing')}, Endpoint={last.get('Endpoint')})",
    )


def _credentials(ctx):
    """The run's own keys, read from the tool environment the context provides."""
    env = ctx.subprocess_env()
    found = EnvProvider(environ=env).load()
    if found is None and env.get("AWS_SHARED_CREDENTIALS_FILE"):
        found = SharedCredentialProvider(creds_filename=env["AWS_SHARED_CREDENTIALS_FILE"],
                                         profile_name=env.get("AWS_PROFILE", "default")).load()
    assert found is not None, "the tool environment carries no signing keys"
    return found.get_frozen_credentials()


def _tls(ctx) -> ssl.SSLContext:
    """A context verifying the target with the trust the runner names for it."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_request(ctx, method, url, *, body=None, raw=None, content_type="application/json"):
    """SigV4-signed ('es') request to a domain endpoint -> (status, parsed_json).

    Signs with the credentials ctx wired for this account, never boto3's ambient chain, and
    sends with stdlib urllib so no third-party HTTP client is needed.
    """
    frozen = _credentials(ctx)
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
    elif body is not None:
        data = json.dumps(body).encode()
    else:
        data = None
    headers = {"Content-Type": content_type} if data is not None else {}
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(frozen, "es", ctx.region).add_auth(aws_req)
    req = urllib.request.Request(url, data=data, method=method, headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=120, context=_tls(ctx)) as resp:
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"raw": text}
    except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:  # the endpoint did not answer at all
        raise AssertionError(
            f"{DATAPLANE_MARKER}: signed {method} to the domain endpoint did not complete: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


def _wait_data_plane_ready(ctx, base: str, timeout_s: float = 300.0) -> None:
    """A published Endpoint does not mean the authorizer has the access policy yet; signed requests
    can 403 for a while. Poll a cheap GET until it clears."""
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status, _ = _signed_request(ctx, "GET", f"{base}/")
        if status != 403:
            return
        time.sleep(2.0)
    raise AssertionError(
        f"domain data plane still answered 403 after {timeout_s}s (last status {status})",
    )


_SCENARIO = "osc-enforce-https-signed"
_INDEX = "sim2real-transport"


def _unsigned_https(ctx, method: str, url: str, *, body=None):
    """An UNSIGNED HTTPS request -> (status, parsed_json). No credentials are attached at all."""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60, context=_tls(ctx)) as resp:
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"raw": text}
    except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
        raise AssertionError(
            f"{DATAPLANE_MARKER}: unsigned {method} to the HTTPS domain endpoint did not complete: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """On a domain created with EnforceHTTPS=true an unsigned HTTPS request is refused 403 by the
    resource policy, read or write, while the identical request SigV4-signed succeeds, and the
    refused write lands no document.
    """
    osc = ctx.client("opensearch")
    domain = _create_domain(ctx, scenario=_SCENARIO)
    host = _wait_searchable(ctx, domain)
    base = ctx.endpoint_url(host).rstrip("/")
    _wait_data_plane_ready(ctx, base)

    opts = osc.describe_domain(DomainName=domain)["DomainStatus"]["DomainEndpointOptions"]
    assert opts.get("EnforceHTTPS") is True, (
        f"the control plane reports EnforceHTTPS {opts.get('EnforceHTTPS')!r} for a domain created "
        f"with True, so there is no enforcement to test: {opts!r}"
    )

    status, created = _signed_request(ctx, "PUT", f"{base}/{_INDEX}", body={
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 1}}})
    assert status == 200, f"creating index {_INDEX!r} returned HTTP {status!r}: {created!r}"
    status, seeded = _signed_request(ctx, "PUT", f"{base}/{_INDEX}/_doc/seed?refresh=true",
                                     body={"via": "https-signed"})
    assert status == 201, f"signed HTTPS PUT of the seed document returned HTTP {status!r}: {seeded!r}"

    # --- (a) unsigned HTTPS is refused by the access policy --------------------------------------
    status, denied = _unsigned_https(ctx, "GET", f"{base}/_search")
    assert status == 403, (
        f"an UNSIGNED HTTPS GET /_search returned HTTP {status!r}, expected 403: {denied!r}"
    )
    assert "User: anonymous is not authorized to perform: es:ESHttpGet" in str(denied.get("Message")), (
        f"the unsigned GET was refused, but not as an anonymous es:ESHttpGet: {denied!r}"
    )
    assert "hits" not in denied, f"a refused unsigned _search still returned hits: {denied!r}"
    status, denied_put = _unsigned_https(ctx, "PUT", f"{base}/{_INDEX}/_doc/via-unsigned?refresh=true",
                                         body={"via": "https-unsigned"})
    assert status == 403, (
        f"an UNSIGNED HTTPS PUT of a document returned HTTP {status!r}, expected 403: {denied_put!r}"
    )
    assert "User: anonymous is not authorized to perform: es:ESHttpPut" in str(denied_put.get("Message")), (
        f"the unsigned PUT was refused, but not as an anonymous es:ESHttpPut: {denied_put!r}"
    )

    # --- (b) positive control: the identical request, signed, over HTTPS -------------------------
    status, found = _signed_request(ctx, "GET", f"{base}/_search")
    assert status == 200, f"the SIGNED HTTPS GET /_search returned HTTP {status!r}: {found!r}"
    ids = {h.get("_id") for h in found.get("hits", {}).get("hits", []) if h.get("_index") == _INDEX}
    assert ids == {"seed"}, (
        f"the signed _search sees documents {sorted(ids)!r} in {_INDEX!r}, expected only the seed -- "
        f"a refused write must not have landed"
    )
    for refused_id in ("via-unsigned",):
        status, doc = _signed_request(ctx, "GET", f"{base}/{_INDEX}/_doc/{refused_id}")
        assert status == 404 and doc.get("found") is False, (
            f"document {refused_id!r}, whose write was refused, answers HTTP {status!r}: {doc!r}"
        )
    status, ok = _signed_request(ctx, "PUT", f"{base}/{_INDEX}/_doc/via-signed?refresh=true",
                                 body={"via": "https-signed"})
    assert status == 201, f"the SIGNED HTTPS PUT of a document returned HTTP {status!r}: {ok!r}"
    status, doc = _signed_request(ctx, "GET", f"{base}/{_INDEX}/_doc/via-signed")
    assert status == 200 and doc.get("_source") == {"via": "https-signed"}, (
        f"the signed HTTPS write did not read back: HTTP {status!r} {doc!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
