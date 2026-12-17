"""document-id-over-512-bytes-rejected."""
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

CHECK = "document-id-over-512-bytes-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

INDEX = "longids"
ID_LIMIT_BYTES = 512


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
    name = ctx.unique_name("sim2real-osi-").lower()[:28].rstrip("-")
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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A document id of 512 bytes is stored and read back, while one of 513 bytes is refused by
    request validation and leaves the index with the one stored document.

    Reference: https://docs.opensearch.org/latest/field-types/metadata-fields/id/
    """
    osc = ctx.client("opensearch")
    name = _launch_domain(ctx, osc)
    node = _Node(ctx, _endpoint_when_ready(ctx, osc, name))
    node.await_authorized(ctx)

    status, made = node.send("PUT", f"/{INDEX}", {
        "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    })
    assert status == 200 and made.get("acknowledged") is True, (
        f"creating the index answered {status}: {made!r}"
    )

    longest = "k" * ID_LIMIT_BYTES
    status, put = node.send("PUT", f"/{INDEX}/_doc/{longest}?refresh=true", {"size": "limit"})
    assert status == 201 and put.get("_id") == longest, (
        f"a {ID_LIMIT_BYTES}-byte id answered {status} with an id of "
        f"{len(put.get('_id') or '')} characters: result {put.get('result')!r}"
    )
    status, got_back = node.send("GET", f"/{INDEX}/_doc/{longest}")
    assert status == 200 and got_back.get("_source") == {"size": "limit"}, (
        f"the {ID_LIMIT_BYTES}-byte id reads back as {status}: found={got_back.get('found')!r}"
    )

    too_long = "k" * (ID_LIMIT_BYTES + 1)
    status, refused = node.send("PUT", f"/{INDEX}/_doc/{too_long}?refresh=true", {"size": "over"})
    error = refused.get("error") if isinstance(refused, dict) else None
    got = (status, (error or {}).get("type"), (error or {}).get("reason"))
    assert got == (
        400, "action_request_validation_exception",
        f"Validation Failed: 1: id [{too_long}] is too long, must be no longer than "
        f"{ID_LIMIT_BYTES} bytes but was: {ID_LIMIT_BYTES + 1};",
    ), f"a {ID_LIMIT_BYTES + 1}-byte id answered {got[:2]!r} with reason {got[2]!r}"

    status, counted = node.send("GET", f"/{INDEX}/_count")
    assert status == 200 and counted.get("count") == 1, (
        f"after the refusal _count answered {status}: {counted!r}"
    )
    status, listed = node.send("POST", f"/{INDEX}/_search", {"query": {"term": {"size": "over"}}})
    total = listed.get("hits", {}).get("total", {}).get("value") if status == 200 else None
    assert total == 0, f"the refused document is searchable: {status} total={total!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
