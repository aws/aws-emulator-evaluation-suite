"""terms-query-over-max-terms-count-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

CHECK = "terms-query-over-max-terms-count-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

INDEX = "palette"
TERMS_CAP = 3
COLOURS = ["red", "green", "blue", "cyan"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 120.0))


def _launch_domain(ctx, osc) -> str:
    """One t3.small.search node on gp3, data plane open only to this account's principals."""
    name = ctx.unique_name("sim2real-ost-").lower()[:28].rstrip("-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "es:ESHttp*",
            "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        }],
    }
    pause = 2.0
    for attempt in range(6):
        try:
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
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 5:
                raise
            time.sleep(pause)
            pause *= 2
    ctx.on_cleanup(_teardown(lambda n=name: osc.delete_domain(DomainName=n),
                             "ResourceNotFoundException"))
    return name


def _endpoint_when_ready(ctx, osc, name: str) -> str:
    """Backing-off poll until the domain stops processing and publishes its endpoint."""
    deadline = time.monotonic() + _bounded(ctx, 1700.0)
    gap = 2.0
    while True:
        status = osc.describe_domain(DomainName=name)["DomainStatus"]
        if status.get("Endpoint") and status.get("Processing") is False:
            return status["Endpoint"]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"domain never became active: Processing={status.get('Processing')!r}, "
                f"Endpoint present={bool(status.get('Endpoint'))}"
            )
        time.sleep(gap)
        gap = min(gap * 2, 30.0)


class _Node:
    """SigV4-signed JSON requests to the domain's published endpoint."""

    def __init__(self, ctx, host: str):
        env = ctx.subprocess_env()
        self.creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                                 env.get("AWS_SESSION_TOKEN"))
        self.base = ctx.endpoint_url(host).rstrip("/")
        self.region = ctx.region
        self.tls = _ssl_context(ctx.http_verify)

    def send(self, method: str, path: str, body=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {} if data is None else {"Content-Type": "application/json"}
        signed = AWSRequest(method=method, url=self.base + path, data=data, headers=headers)
        SigV4Auth(self.creds, "es", self.region).add_auth(signed)
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers=dict(signed.headers))
        try:
            with urllib.request.urlopen(req, timeout=60, context=self.tls) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw or b"{}")
            except ValueError:
                return exc.code, {"unparsed": raw[:300].decode(errors="replace")}

    def await_authorized(self, ctx) -> None:
        """The access policy reaches the data plane after the domain turns active."""
        deadline = time.monotonic() + _bounded(ctx, 600.0)
        gap = 2.0
        while True:
            status, answer = self.send("GET", "/")
            if status != 403 or time.monotonic() > deadline:
                break
            time.sleep(gap)
            gap = min(gap * 2, 20.0)
        assert status == 200, f"GET / on the new domain answered {status}: {answer!r}"


def _matching_ids(node, values) -> tuple:
    status, body = node.send("POST", f"/{INDEX}/_search", {
        "size": 10, "query": {"terms": {"colour": values}},
    })
    hits = body.get("hits", {}).get("hits") if isinstance(body, dict) else None
    return status, body, (None if hits is None else {h["_id"] for h in hits})


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A terms query naming more values than index.max_terms_count is refused with the limit and
    the count in its reason, while one at the limit matches; raising the setting admits the same query.

    Reference: https://docs.opensearch.org/latest/install-and-configure/configuring-opensearch/index-settings/
    """
    osc = ctx.client("opensearch")
    name = _launch_domain(ctx, osc)
    node = _Node(ctx, _endpoint_when_ready(ctx, osc, name))
    node.await_authorized(ctx)

    status, made = node.send("PUT", f"/{INDEX}", {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0,
                               "max_terms_count": TERMS_CAP}},
        "mappings": {"properties": {"colour": {"type": "keyword"}}},
    })
    assert status == 200 and made.get("acknowledged") is True, (
        f"creating the index answered {status}: {made!r}"
    )
    for colour in COLOURS:
        status, put = node.send("PUT", f"/{INDEX}/_doc/{colour}", {"colour": colour})
        assert status == 201, f"indexing {colour!r} answered {status}: {put!r}"
    status, refreshed = node.send("POST", f"/{INDEX}/_refresh")
    assert status == 200, f"_refresh answered {status}: {refreshed!r}"

    status, body, ids = _matching_ids(node, COLOURS[:TERMS_CAP])
    assert status == 200 and ids == set(COLOURS[:TERMS_CAP]), (
        f"a terms query at the limit answered {status} with ids {ids!r}: {body!r}"
    )

    status, body, ids = _matching_ids(node, COLOURS)
    error = body.get("error") if isinstance(body, dict) else None
    causes = (error or {}).get("root_cause") or [{}]
    got = (status, (error or {}).get("type"), causes[0].get("type"), causes[0].get("reason"))
    assert got == (
        400, "search_phase_execution_exception", "query_shard_exception",
        f"failed to create query: The number of terms [{len(COLOURS)}] used in the Terms Query request has exceeded the "
        f"allowed maximum of [{TERMS_CAP}]. This maximum can be set by changing the "
        "[index.max_terms_count] index level setting.",
    ), f"a terms query one past the limit answered {got!r}"
    assert ids is None, f"the refused query still returned hits: {ids!r}"

    status, raised = node.send("PUT", f"/{INDEX}/_settings",
                               {"index": {"max_terms_count": len(COLOURS)}})
    assert status == 200 and raised.get("acknowledged") is True, (
        f"raising max_terms_count answered {status}: {raised!r}"
    )
    status, body, ids = _matching_ids(node, COLOURS)
    assert status == 200 and ids == set(COLOURS), (
        f"the same terms query after raising the limit answered {status} with ids {ids!r}: {body!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
