"""disable-encryption-at-rest-on-customer-key-domain-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disable-encryption-at-rest-on-customer-key-domain-rejected"
GROUP = "domain-config-validation"
SERVICES = ["kms", "opensearch"]

_SOURCE_VERSION = "OpenSearch_2.17"


def _cap(ctx, seconds: float) -> float:
    """``seconds``, cut to what the runner leaves this check minus a margin for teardown."""
    left = ctx.time_left()
    left = 3600.0 if left is None else left
    return max(5.0, min(seconds, left - 120.0))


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDomainConfig turning encryption at rest off on a customer-key domain is refused.

    A dry run naming the same key is accepted, and afterwards the domain's config still names the
    key and the key's grants for the domain are exactly as before the refused change.
    """
    osc = ctx.client("opensearch")
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-kdx")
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
    ear = {"Enabled": True, "KmsKeyId": key["Arn"]}

    osc.create_domain(
        DomainName=name, EngineVersion=_SOURCE_VERSION,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        EncryptionAtRestOptions=ear,
        TagList=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(lambda n=name: _drop_domain(osc, n))

    status = _settled(ctx, osc, name, 2400.0)
    assert status["ARN"] == domain_arn, f"domain ARN {status['ARN']!r}, expected {domain_arn!r}"
    grants = []
    grant_deadline = time.monotonic() + _cap(ctx, 300.0)
    while not grants:
        grants = _domain_grants(kms, key["KeyId"], principal, domain_arn)
        if not grants:
            assert time.monotonic() < grant_deadline, "the domain took no grant on its key"
            time.sleep(2)
    grant_ids = sorted(g["GrantId"] for g in grants)

    same = osc.update_domain_config(DomainName=name, EncryptionAtRestOptions=ear,
                                    DryRun=True, DryRunMode="Basic")
    deployment = (same.get("DryRunResults") or {}).get("DeploymentType")
    assert deployment == "None", f"a dry run keeping the key named deployment {deployment!r}"

    got = _refusal(lambda: osc.update_domain_config(
        DomainName=name, EncryptionAtRestOptions={"Enabled": False}))
    want = ("ValidationException", "Once enabled, encryption at rest cannot be disabled")
    assert got == want, f"disabling encryption at rest answered {got!r}, expected {want!r}"

    config = osc.describe_domain_config(DomainName=name)["DomainConfig"]["EncryptionAtRestOptions"]
    kept = {k: config["Options"].get(k) for k in ("Enabled", "KmsKeyId")}
    assert kept == ear, f"after the refusal the config reads {kept!r}, expected {ear!r}"
    still = sorted(g["GrantId"] for g in _domain_grants(kms, key["KeyId"], principal, domain_arn))
    assert still == grant_ids, f"the key's grants for the domain moved from {grant_ids} to {still}"

    osc.delete_domain(DomainName=name)
    absent = _gone(osc, name, _cap(ctx, 1500.0))
    assert absent == ("ResourceNotFoundException", f"Domain not found: {name}"), (
        f"a deleted domain is described with {absent!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
