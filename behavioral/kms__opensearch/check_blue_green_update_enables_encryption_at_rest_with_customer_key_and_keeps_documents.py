"""blue-green-update-enables-encryption-at-rest-with-customer-key-and-keeps-documents."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-update-enables-encryption-at-rest-with-customer-key-and-keeps-documents"
GROUP = "domain-config-change"
SERVICES = ["kms", "opensearch"]

_SOURCE_VERSION = "OpenSearch_2.17"
_INDEX = "ledger"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _cap(ctx, seconds: float) -> float:
    """``seconds``, cut to what the runner leaves this check minus a margin for teardown."""
    left = ctx.time_left()
    left = 3600.0 if left is None else left
    return max(5.0, min(seconds, left - 120.0))


def _signed(ctx, base: str, method: str, path: str, body=None):
    """One SigV4 ('es') request to the domain; returns (status, parsed body) or (None, reason)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = base + path
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, "es", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=data, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"null")
        except ValueError:
            return exc.code, raw[:300]
    except OSError as exc:
        return None, repr(exc)


def _signed_ready(ctx, base: str, method: str, path: str, body=None):
    """``_signed`` retried while a new endpoint or its access policy is still coming up."""
    status, payload = None, None
    for attempt in range(10):
        status, payload = _signed(ctx, base, method, path, body)
        if status is not None and status not in (403, 502, 503):
            return status, payload
        time.sleep(min(30.0, 2.0 * (2 ** attempt)))
    return status, payload


def _settled(ctx, osc, name: str, cap_s: float) -> dict:
    """DescribeDomain backing off from 2 s until the domain is created, idle and has an endpoint."""
    deadline = time.monotonic() + _cap(ctx, cap_s)
    delay = 2.0
    while True:
        st = osc.describe_domain(DomainName=name)["DomainStatus"]
        if (st.get("Created") and st.get("Processing") is False
                and not st.get("UpgradeProcessing") and st.get("Endpoint")):
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} not settled: Processing={st.get('Processing')!r}, "
                                 f"status={st.get('DomainProcessingStatus')!r}")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _gone(osc, name: str, cap_s: float) -> tuple:
    """Poll DescribeDomain until it refuses; return (code, message) of that refusal."""
    deadline = time.monotonic() + cap_s
    delay = 2.0
    while True:
        try:
            osc.describe_domain(DomainName=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still described {cap_s:.0f}s after DeleteDomain")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _drop_domain(osc, name: str) -> None:
    """Delete the domain and wait until it is gone, so its key outlives it."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(osc, name, 1500.0)


def _domain_grants(kms, key_id: str, principal: str, domain_arn: str) -> list:
    """Grants on the key to ``principal`` whose encryption context names ``domain_arn``."""
    found, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_id, **({"Marker": marker} if marker else {}))
        for g in page.get("Grants", []):
            subset = (g.get("Constraints") or {}).get("EncryptionContextSubset") or {}
            if g.get("GranteePrincipal") == principal and subset.get("domainARN") == domain_arn:
                found.append(g)
        if not page.get("Truncated"):
            return found
        marker = page["NextMarker"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Enabling encryption at rest on a live domain runs a blue/green change that ends COMPLETED.

    The domain then names the customer key, OpenSearch holds a key grant it lacked before, and a
    document written before the change is still served from the new environment.
    """
    osc = ctx.client("opensearch")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-kbg")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    domain_arn = f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{name}"
    principal = f"es.{ctx.region}.amazonaws.com"

    key = kms.create_key(Description=f"sim2real {name} encryption at rest",
                         Tags=[{"TagKey": "sim2real", "TagValue": name}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    key_id_shape = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(key_id_shape, key["KeyId"]), "CreateKey returned a KeyId that is not a UUID"
    key_arn_shape = (rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:"
                     rf"{re.escape(ctx.account)}:key/{re.escape(key['KeyId'])}")
    assert re.fullmatch(key_arn_shape, key["Arn"]), (
        "CreateKey returned an Arn that is not this Region and account's key ARN for its KeyId")
    key_arn = key["Arn"]

    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "es:ESHttp*", "Resource": f"{domain_arn}/*"}]}
    osc.create_domain(
        DomainName=name, EngineVersion=_SOURCE_VERSION,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        EncryptionAtRestOptions={"Enabled": False},
        DomainEndpointOptions={"EnforceHTTPS": True},
        AccessPolicies=json.dumps(policy),
        TagList=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(lambda n=name: _drop_domain(osc, n))

    status = _settled(ctx, osc, name, 2400.0)
    assert status["ARN"] == domain_arn, f"domain ARN {status['ARN']!r}, expected {domain_arn!r}"
    before = status.get("EncryptionAtRestOptions") or {}
    assert before.get("Enabled") is False, f"new domain reads EncryptionAtRestOptions {before!r}"
    assert _domain_grants(kms, key["KeyId"], principal, domain_arn) == [], (
        "the key already holds a grant for a domain that does not use it")

    base = ctx.endpoint_url(status["Endpoint"])
    marker = ctx.unique_name("m")
    code, put = _signed_ready(ctx, base, "PUT", f"/{_INDEX}/_doc/1?refresh=true", {"marker": marker})
    assert code == 201, f"indexing a document answered {code!r}: {put!r}"

    ear = {"Enabled": True, "KmsKeyId": key_arn}
    dry = osc.update_domain_config(DomainName=name, EncryptionAtRestOptions=ear,
                                   DryRun=True, DryRunMode="Basic")
    deployment = (dry.get("DryRunResults") or {}).get("DeploymentType")
    assert deployment == "Blue/Green", f"dry run named deployment type {deployment!r}"

    change = osc.update_domain_config(DomainName=name, EncryptionAtRestOptions=ear)
    change_id = change["DomainConfig"]["ChangeProgressDetails"]["ChangeId"]
    assert isinstance(change_id, str) and len(change_id) == 36, f"change id {change_id!r}"

    deadline = time.monotonic() + _cap(ctx, 3000.0)
    delay = 2.0
    while True:
        progress = osc.describe_domain_change_progress(
            DomainName=name, ChangeId=change_id)["ChangeProgressStatus"]
        if progress.get("Status") in ("COMPLETED", "FAILED"):
            break
        assert time.monotonic() < deadline, f"change still {progress.get('Status')!r}"
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)
    assert progress["Status"] == "COMPLETED", f"blue/green change ended {progress!r}"

    after = _settled(ctx, osc, name, 1200.0)
    got = {k: (after.get("EncryptionAtRestOptions") or {}).get(k) for k in ("Enabled", "KmsKeyId")}
    assert got == ear, f"after the change EncryptionAtRestOptions reads {got!r}, expected {ear!r}"

    grants = []
    grant_deadline = time.monotonic() + _cap(ctx, 300.0)
    while not grants:
        grants = _domain_grants(kms, key["KeyId"], principal, domain_arn)
        if not grants:
            assert time.monotonic() < grant_deadline, (
                f"no grant to {principal} for this domain appeared on the key")
            time.sleep(2)
    ops = set().union(*(set(g.get("Operations") or []) for g in grants))
    assert {"Decrypt", "GenerateDataKey"} <= ops, f"the domain's grants allow only {sorted(ops)!r}"

    base = ctx.endpoint_url(after["Endpoint"])
    code, doc = _signed_ready(ctx, base, "GET", f"/{_INDEX}/_doc/1")
    assert code == 200 and isinstance(doc, dict), f"reading the document answered {code!r}: {doc!r}"
    assert doc.get("found") is True and doc.get("_source") == {"marker": marker}, (
        f"the document written before the change reads {doc!r}")

    osc.delete_domain(DomainName=name)
    absent = _gone(osc, name, _cap(ctx, 1500.0))
    assert absent == ("ResourceNotFoundException", f"Domain not found: {name}"), (
        f"a deleted domain is described with {absent!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
