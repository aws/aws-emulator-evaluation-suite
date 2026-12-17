"""external-version-not-above-stored-version-rejected."""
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

CHECK = "external-version-not-above-stored-version-rejected"
GROUP = "data-plane"
SERVICES = ["opensearch"]

INDEX = "ledger"
DOC = "entry"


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
    name = ctx.unique_name("sim2real-osv-").lower()[:28].rstrip("-")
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


def _write(node, version: int, version_type: str, label: str):
    return node.send(
        "PUT", f"/{INDEX}/_doc/{DOC}?version={version}&version_type={version_type}",
        {"label": label},
    )


def _conflict(answer) -> tuple:
    status, body = answer
    error = body.get("error") if isinstance(body, dict) else None
    return status, (error or {}).get("type"), (error or {}).get("reason")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With version_type=external a write must carry a version above the stored one: an equal or
    lower version is refused and the document keeps its version, while external_gte admits an equal one.

    Reference: https://docs.opensearch.org/latest/api-reference/document-apis/index-document/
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

    status, first = _write(node, 5, "external", "five")
    assert status == 201 and first.get("_version") == 5, (
        f"the first external write at version 5 answered {status}: {first!r}"
    )

    for stale in (5, 3):
        got = _conflict(_write(node, stale, "external", f"stale-{stale}"))
        assert got == (
            409, "version_conflict_engine_exception",
            f"[{DOC}]: version conflict, current version [5] is higher or equal to the one "
            f"provided [{stale}]",
        ), f"an external write at version {stale} over version 5 answered {got!r}"

    status, held = node.send("GET", f"/{INDEX}/_doc/{DOC}")
    assert status == 200 and (held.get("_version"), held.get("_source")) == (5, {"label": "five"}), (
        f"after the refused writes the document reads {status} {held!r}"
    )

    status, newer = _write(node, 9, "external", "nine")
    assert status == 200 and (newer.get("result"), newer.get("_version")) == ("updated", 9), (
        f"an external write at version 9 answered {status}: {newer!r}"
    )
    status, equal = _write(node, 9, "external_gte", "nine-again")
    assert status == 200 and (equal.get("result"), equal.get("_version")) == ("updated", 9), (
        f"an external_gte write at the stored version 9 answered {status}: {equal!r}"
    )
    status, final = node.send("GET", f"/{INDEX}/_doc/{DOC}")
    assert status == 200 and (final.get("_version"), final.get("_source")) == (
        9, {"label": "nine-again"}
    ), f"the document finally reads {status} {final!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
