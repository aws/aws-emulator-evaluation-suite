"""albos-fgac-and-node-to-node-encryption-cannot-be-disabled-once-enabled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-fgac-and-node-to-node-encryption-cannot-be-disabled-once-enabled"
GROUP = "validation"
SERVICES = ["opensearch"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a live FGAC domain, UpdateDomainConfig disabling fine-grained access control or node-to-node
    encryption is refused ValidationException and both stay enabled, while an access-policy update is accepted.

    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/fgac.html
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-ao-")
    _create(ctx, osc, name, NodeToNodeEncryptionOptions={"Enabled": True},
            AdvancedSecurityOptions=_fgac(_MASTER))
    _settled(osc, name)

    # Positive control: the domain accepts a configuration change at all.
    osc.update_domain_config(DomainName=name, AccessPolicies=_policy(ctx, name))

    got = _error(lambda: osc.update_domain_config(
        DomainName=name, AdvancedSecurityOptions={"Enabled": False}))
    expected = ("ValidationException", "You can't disable advanced security options once you enable it.")
    assert got == expected, f"disabling FGAC was answered {got!r}, expected {expected!r}"
    got = _error(lambda: osc.update_domain_config(
        DomainName=name, NodeToNodeEncryptionOptions={"Enabled": False}))
    expected = ("ValidationException", "Once enabled, node to node encryption cannot be disabled")
    assert got == expected, f"disabling node-to-node encryption was answered {got!r}, expected {expected!r}"

    config = osc.describe_domain_config(DomainName=name)["DomainConfig"]
    flags = (config["AdvancedSecurityOptions"]["Options"]["Enabled"],
             config["NodeToNodeEncryptionOptions"]["Options"]["Enabled"])
    assert flags == (True, True), f"after the refused updates FGAC and node-to-node read {flags!r}, expected (True, True)"


# ===== helpers =====
#: One t3.small.search data node on OpenSearch 2.11 with every FGAC co-requirement enabled.
_SHAPE = {
    "EngineVersion": "OpenSearch_2.11",
    "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1,
                      "ZoneAwarenessEnabled": False, "MultiAZWithStandbyEnabled": False},
    "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
    "EncryptionAtRestOptions": {"Enabled": True},
    "DomainEndpointOptions": {"EnforceHTTPS": True, "TLSSecurityPolicy": "Policy-Min-TLS-1-2-2019-07"},
}
#: An FGAC admin password meeting every complexity class (never asserted).
_MASTER = "Fl1nt-Analytics!"


def _fgac(password):
    return {"Enabled": True, "InternalUserDatabaseEnabled": True,
            "MasterUserOptions": {"MasterUserName": "admin", "MasterUserPassword": password}}


def _policy(ctx, name):
    """An access policy granting es:* on the domain to any principal of this account."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "es:*",
        "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        "Condition": {"StringEquals": {"aws:PrincipalAccount": ctx.account}}}]})


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


def _domain_status(osc, domain_name: str, deadline: float) -> dict:
    """DescribeDomain's DomainStatus, retried every 2 s on throttling until ``deadline``."""
    while True:
        try:
            return osc.describe_domain(DomainName=domain_name)["DomainStatus"]
        except ClientError as exc:
            if (exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES
                    or time.monotonic() >= deadline):
                raise
        time.sleep(2.0)


def _settled(osc, name, timeout_s=3600.0):
    """Poll DescribeDomain until the domain is created and no longer processing a change."""
    deadline = time.monotonic() + timeout_s
    while True:
        st = _domain_status(osc, name, deadline)
        if st["Created"] and not st["Processing"] and not st.get("UpgradeProcessing"):
            return st
        if time.monotonic() >= deadline:
            raise AssertionError(f"domain {name} still processing after {timeout_s}s: {st.get('DomainProcessingStatus')!r}")
        time.sleep(2.0)

def _drop_domain(osc, name):
    """Teardown: delete the domain unless it is already gone; any other failure raises."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

def _create(ctx, osc, name, **overrides):
    """CreateDomain with the delete registered BEFORE the create."""
    ctx.on_cleanup(lambda: _drop_domain(osc, name))
    kw = {**_SHAPE, "DomainName": name, "AccessPolicies": _policy(ctx, name), **overrides}
    return osc.create_domain(TagList=[{"Key": "sim2real:managed", "Value": "true"}], **kw)["DomainStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
