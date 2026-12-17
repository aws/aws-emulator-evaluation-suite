"""mapping-total-fields-limit-refuses-the-field-past-the-limit-rejected."""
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

CHECK = "mapping-total-fields-limit-refuses-the-field-past-the-limit-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

INDEX = "fieldcap"
FIELD_LIMIT = 4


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
    name = ctx.unique_name("sim2real-osf-").lower()[:28].rstrip("-")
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


def _mapped_fields(node) -> set:
    status, body = node.send("GET", f"/{INDEX}/_mapping")
    assert status == 200, f"GET _mapping answered {status}: {body!r}"
    return set(body[INDEX]["mappings"]["properties"])


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A document whose dynamic field would push the mapping past index.mapping.total_fields.limit
    is refused whole, adding neither the field nor the document; the field at the limit is mapped.

    Reference: https://docs.opensearch.org/latest/mappings/
    """
    osc = ctx.client("opensearch")
    name = _launch_domain(ctx, osc)
    node = _Node(ctx, _endpoint_when_ready(ctx, osc, name))
    node.await_authorized(ctx)

    status, made = node.send("PUT", f"/{INDEX}", {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0,
                               "mapping.total_fields.limit": FIELD_LIMIT}},
        "mappings": {"properties": {"alpha": {"type": "keyword"}, "beta": {"type": "keyword"},
                                    "gamma": {"type": "keyword"}}},
    })
    assert status == 200 and made.get("acknowledged") is True, (
        f"creating the index answered {status}: {made!r}"
    )

    # A numeric value maps one long field, so this document reaches the limit exactly.
    status, at_limit = node.send("PUT", f"/{INDEX}/_doc/fits?refresh=true",
                                 {"alpha": "a", "delta": 1})
    assert status == 201 and at_limit.get("result") == "created", (
        f"the document adding field {FIELD_LIMIT} of {FIELD_LIMIT} answered {status}: {at_limit!r}"
    )
    assert _mapped_fields(node) == {"alpha", "beta", "gamma", "delta"}, (
        "the dynamic field at the limit was not mapped"
    )

    status, over = node.send("PUT", f"/{INDEX}/_doc/spills?refresh=true",
                             {"alpha": "b", "epsilon": 2})
    error = over.get("error") if isinstance(over, dict) else None
    got = (status, (error or {}).get("type"), (error or {}).get("reason"))
    assert got == (400, "illegal_argument_exception",
                   f"Limit of total fields [{FIELD_LIMIT}] has been exceeded"), (
        f"the document adding a field past the limit answered {got!r}"
    )

    fields = _mapped_fields(node)
    assert "epsilon" not in fields, f"the refused field was mapped anyway: {sorted(fields)!r}"
    status, missing = node.send("GET", f"/{INDEX}/_doc/spills")
    assert status == 404 and missing.get("found") is False, (
        f"the refused document was stored: {status} {missing!r}"
    )
    status, counted = node.send("GET", f"/{INDEX}/_count")
    assert status == 200 and counted.get("count") == 1, f"_count answered {status}: {counted!r}"

    status, raised = node.send("PUT", f"/{INDEX}/_settings",
                               {"index": {"mapping.total_fields.limit": FIELD_LIMIT + 1}})
    assert status == 200 and raised.get("acknowledged") is True, (
        f"raising the limit answered {status}: {raised!r}"
    )
    status, again = node.send("PUT", f"/{INDEX}/_doc/spills?refresh=true",
                              {"alpha": "b", "epsilon": 2})
    assert status == 201 and again.get("result") == "created", (
        f"the same document after raising the limit answered {status}: {again!r}"
    )
    status, stored = node.send("GET", f"/{INDEX}/_doc/spills")
    assert status == 200 and stored.get("_source") == {"alpha": "b", "epsilon": 2}, (
        f"the accepted document reads back as {status} {stored!r}"
    )
    assert "epsilon" in _mapped_fields(node), "the field accepted under the raised limit is unmapped"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
