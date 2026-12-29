"""upgrade-domain-on-customer-key-domain-keeps-key-grant-and-documents."""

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

CHECK = "upgrade-domain-on-customer-key-domain-keeps-key-grant-and-documents"
GROUP = "domain-upgrade"
SERVICES = ["kms", "opensearch"]

_SOURCE_VERSION = "OpenSearch_2.17"
_INDEX = "orders"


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


def _awaited_grants(ctx, kms, key_id: str, principal: str, domain_arn: str, who: str) -> list:
    """The domain's grants on the key, polled until at least one is listed (grants propagate)."""
    deadline = time.monotonic() + _cap(ctx, 300.0)
    while True:
        grants = _domain_grants(kms, key_id, principal, domain_arn)
        if grants:
            return grants
        assert time.monotonic() < deadline, f"{who} holds no grant on its key"
        time.sleep(2)


def _version_key(version: str) -> tuple:
    """(major, minor) of an ``OpenSearch_<major>.<minor>`` version string."""
    major, minor = version.split("_", 1)[1].split(".")
    return int(major), int(minor)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpgradeDomain on a domain encrypted with a customer key ends SUCCEEDED on the next version.

    The domain keeps its id, the same key and every grant it held on the key before the upgrade,
    records one SUCCEEDED upgrade, and a document written before the upgrade is still served.
    """
    osc = ctx.client("opensearch")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-kup")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    domain_arn = f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{name}"
    principal = f"es.{ctx.region}.amazonaws.com"

    key = kms.create_key(Description=f"sim2real {name} upgrade key",
                         Tags=[{"TagKey": "sim2real", "TagValue": name}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    key_id_shape = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(key_id_shape, key["KeyId"]), "CreateKey returned a KeyId that is not a UUID"
    key_arn_shape = (rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:"
                     rf"{re.escape(ctx.account)}:key/{re.escape(key['KeyId'])}")
    assert re.fullmatch(key_arn_shape, key["Arn"]), (
        "CreateKey returned an Arn that is not this Region and account's key ARN for its KeyId")
    ear = {"Enabled": True, "KmsKeyId": key["Arn"]}

    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "es:ESHttp*", "Resource": f"{domain_arn}/*"}]}
    osc.create_domain(
        DomainName=name, EngineVersion=_SOURCE_VERSION,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        EncryptionAtRestOptions=ear,
        DomainEndpointOptions={"EnforceHTTPS": True},
        AccessPolicies=json.dumps(policy),
        TagList=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(lambda n=name: _drop_domain(osc, n))

    status = _settled(ctx, osc, name, 2400.0)
    assert status["ARN"] == domain_arn, f"domain ARN {status['ARN']!r}, expected {domain_arn!r}"
    domain_id = status["DomainId"]
    assert domain_id == f"{ctx.account}/{name}", f"domain id {domain_id!r}"

    base = ctx.endpoint_url(status["Endpoint"])
    marker = ctx.unique_name("m")
    code, put = _signed_ready(ctx, base, "PUT", f"/{_INDEX}/_doc/7?refresh=true", {"marker": marker})
    assert code == 201, f"indexing a document answered {code!r}: {put!r}"

    held = _awaited_grants(ctx, kms, key["KeyId"], principal, domain_arn, "the new domain")
    held_ids = {g["GrantId"] for g in held}

    compat = osc.get_compatible_versions(DomainName=name)["CompatibleVersions"]
    assert [c["SourceVersion"] for c in compat] == [_SOURCE_VERSION], f"compatible map {compat!r}"
    newer = sorted((v for v in compat[0]["TargetVersions"] if v.startswith("OpenSearch_")
                    and _version_key(v) > _version_key(_SOURCE_VERSION)), key=_version_key)
    assert newer, f"no newer OpenSearch target for {_SOURCE_VERSION}: {compat!r}"
    target = newer[0]

    started = osc.upgrade_domain(DomainName=name, TargetVersion=target)
    assert (started["DomainName"], started["TargetVersion"]) == (name, target), (
        f"UpgradeDomain echoed {started!r}")

    deadline = time.monotonic() + _cap(ctx, 3000.0)
    delay = 2.0
    while True:
        up = osc.get_upgrade_status(DomainName=name)
        if up.get("UpgradeStep") == "UPGRADE" and up.get("StepStatus") in (
                "SUCCEEDED", "SUCCEEDED_WITH_ISSUES", "FAILED"):
            break
        assert time.monotonic() < deadline, f"upgrade still at {up!r}"
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)
    assert up["StepStatus"] == "SUCCEEDED", f"upgrade ended {up!r}"

    after = _settled(ctx, osc, name, 1200.0)
    got = (after["EngineVersion"], after["DomainId"],
           {k: (after.get("EncryptionAtRestOptions") or {}).get(k) for k in ("Enabled", "KmsKeyId")})
    assert got == (target, domain_id, ear), (
        f"after the upgrade the domain reads {got!r}, expected {(target, domain_id, ear)!r}")
    history = osc.get_upgrade_history(DomainName=name)["UpgradeHistories"]
    assert [h["UpgradeStatus"] for h in history] == ["SUCCEEDED"], f"upgrade history {history!r}"

    grants = _awaited_grants(ctx, kms, key["KeyId"], principal, domain_arn, "the upgraded domain")
    kept = held_ids & {g["GrantId"] for g in grants}
    assert kept == held_ids, (
        f"{len(held_ids - kept)} of the {len(held_ids)} grants the domain held before the upgrade "
        "are gone after it")
    ops = set().union(*(set(g.get("Operations") or []) for g in grants))
    assert {"Decrypt", "GenerateDataKey"} <= ops, (
        f"after the upgrade the key's grants for this domain allow {sorted(ops)!r}")

    base = ctx.endpoint_url(after["Endpoint"])
    code, doc = _signed_ready(ctx, base, "GET", f"/{_INDEX}/_doc/7")
    assert code == 200 and isinstance(doc, dict) and doc.get("_source") == {"marker": marker}, (
        f"the document written before the upgrade reads {code!r}: {doc!r}")

    osc.delete_domain(DomainName=name)
    absent = _gone(osc, name, _cap(ctx, 1500.0))
    assert absent == ("ResourceNotFoundException", f"Domain not found: {name}"), (
        f"a deleted domain is described with {absent!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
