"""update-api-painless-script-increments-and-ctx-op-none-is-noop."""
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

CHECK = "update-api-painless-script-increments-and-ctx-op-none-is-noop"
GROUP = "data-plane"
SERVICES = ["opensearch"]

_INDEX = "counters"
_DOC = "c1"
_START = 41
_INCREMENT_SCRIPT = {
    "lang": "painless",
    "source": "ctx._source.n += params.d",
    "params": {"d": 1},
}
# The script edits the source and then cancels the write: the edit must never reach the index.
_NOOP_SCRIPT = {
    "lang": "painless",
    "source": "ctx._source.n += params.d; ctx.op = 'none'",
    "params": {"d": 100},
}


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
    name = ctx.unique_name("sim2real-osupd-")[:28].rstrip("-")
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


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """_update with a painless script rewrites the stored source and bumps _version (200 'updated');
    a script that sets ctx.op = 'none' answers 'noop' and leaves source, _version and _seq_no as is.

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

    status, put = rest.call("PUT", f"/{_INDEX}/_doc/{_DOC}?refresh=true", {"n": _START})
    assert status == 201 and put.get("result") == "created" and put.get("_version") == 1, (
        f"indexing {_DOC!r} answered HTTP {status}, expected 201 created at _version 1: {put!r}")

    # A scripted update of an existing document runs the script against its stored source.
    status, upd = rest.call("POST", f"/{_INDEX}/_update/{_DOC}?refresh=true",
                            {"script": _INCREMENT_SCRIPT})
    assert status == 200, f"scripted _update answered HTTP {status}, expected 200: {upd!r}"
    assert upd.get("result") == "updated", f"scripted _update result {upd.get('result')!r}, expected 'updated'"
    assert upd.get("_version") == 2, f"scripted _update _version {upd.get('_version')!r}, expected 2"

    status, got = rest.call("GET", f"/{_INDEX}/_doc/{_DOC}")
    assert status == 200 and got.get("found") is True, f"GET {_DOC!r} answered HTTP {status}: {got!r}"
    assert got["_source"] == {"n": _START + 1}, (
        f"stored source after the increment is {got['_source']!r}, expected {{'n': {_START + 1}}}")
    assert got["_version"] == 2, f"GET reports _version {got['_version']!r}, expected 2"
    seq_before = got["_seq_no"]

    # ctx.op = 'none' discards the script's edit: nothing is written.
    status, noop = rest.call("POST", f"/{_INDEX}/_update/{_DOC}?refresh=true",
                             {"script": _NOOP_SCRIPT})
    assert status == 200, f"ctx.op='none' _update answered HTTP {status}, expected 200: {noop!r}"
    assert noop.get("result") == "noop", f"ctx.op='none' _update result {noop.get('result')!r}, expected 'noop'"
    assert noop.get("_version") == 2, (
        f"ctx.op='none' _update reports _version {noop.get('_version')!r}, expected the unchanged 2")

    status, after = rest.call("GET", f"/{_INDEX}/_doc/{_DOC}")
    assert status == 200 and after.get("found") is True, f"GET {_DOC!r} answered HTTP {status}: {after!r}"
    assert after["_source"] == {"n": _START + 1}, (
        f"stored source after the noop is {after['_source']!r}, expected the unchanged "
        f"{{'n': {_START + 1}}}: the script's += 100 must be discarded")
    assert after["_version"] == 2, f"GET after the noop reports _version {after['_version']!r}, expected 2"
    assert after["_seq_no"] == seq_before, (
        f"GET after the noop reports _seq_no {after['_seq_no']!r}, expected the unchanged {seq_before!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
