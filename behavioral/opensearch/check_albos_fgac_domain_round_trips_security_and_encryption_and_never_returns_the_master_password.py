"""albos-fgac-domain-round-trips-security-and-encryption-and-never-returns-the-master-password."""
from __future__ import annotations

import json
import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-fgac-domain-round-trips-security-and-encryption-and-never-returns-the-master-password"
GROUP = "representation"
SERVICES = ["opensearch"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An FGAC domain reads back as declared: internal user DB, both encryptions, HTTPS at TLS 1.2,
    gp3 defaults (3000 IOPS, 125 MiB/s), a default KMS key, anonymous auth off, the policy intact,
    and no admin user options at all: the admin password is write-only.
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-ao-")
    _create(ctx, osc, name, NodeToNodeEncryptionOptions={"Enabled": True},
            AdvancedSecurityOptions=_fgac(_MASTER))
    s = osc.describe_domain(DomainName=name)["DomainStatus"]
    cc = {k: s["ClusterConfig"].get(k) for k in ("InstanceType", "InstanceCount", "ZoneAwarenessEnabled",
                                                  "DedicatedMasterEnabled")}
    assert cc == {"InstanceType": "t3.small.search", "InstanceCount": 1, "ZoneAwarenessEnabled": False,
                  "DedicatedMasterEnabled": False}, f"ClusterConfig reads {s['ClusterConfig']!r}"
    assert s["EBSOptions"] == {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10,
                               "Iops": 3000, "Throughput": 125}, (
        f"gp3 should round-trip with its 3000 IOPS / 125 MiB/s defaults, got {s['EBSOptions']!r}"
    )
    assert s["EngineVersion"] == "OpenSearch_2.11", f"EngineVersion reads {s['EngineVersion']!r}"
    assert s["NodeToNodeEncryptionOptions"] == {"Enabled": True}, f"node-to-node reads {s['NodeToNodeEncryptionOptions']!r}"
    ear = s["EncryptionAtRestOptions"]
    assert ear.get("Enabled") is True and ear.get("KmsKeyId", "").startswith("arn:"), (
        f"at-rest encryption should be on with a default KMS key ARN filled in, got {ear!r}"
    )
    dep = {k: s["DomainEndpointOptions"].get(k) for k in ("EnforceHTTPS", "TLSSecurityPolicy")}
    assert dep == {"EnforceHTTPS": True, "TLSSecurityPolicy": "Policy-Min-TLS-1-2-2019-07"}, (
        f"DomainEndpointOptions reads {s['DomainEndpointOptions']!r}"
    )
    aso = s["AdvancedSecurityOptions"]
    assert {k: aso.get(k) for k in ("Enabled", "InternalUserDatabaseEnabled", "AnonymousAuthEnabled")} == {
        "Enabled": True, "InternalUserDatabaseEnabled": True, "AnonymousAuthEnabled": False}, (
        f"AdvancedSecurityOptions reads {aso!r}"
    )
    assert "MasterUserOptions" not in aso and _MASTER not in json.dumps(s, default=str), (
        f"the master user's password must never be returned, AdvancedSecurityOptions is {aso!r}"
    )
    assert json.loads(s["AccessPolicies"]) == json.loads(_policy(ctx, name)), (
        f"the access policy should round-trip, got {s['AccessPolicies']!r}"
    )
    assert "VPCOptions" not in s and "Endpoints" not in s, (
        f"a public-access domain carries no VPC placement, got {s.get('VPCOptions')!r} / {s.get('Endpoints')!r}"
    )


#: OpenSearch 2.11, one t3.small.search node, 10 GiB gp3, no zone awareness. The service
#: default KMS key is used because a KMS key cannot be deleted immediately.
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
    """Access policy granting es:* on the domain to any principal of this account."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "es:*",
        "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        "Condition": {"StringEquals": {"aws:PrincipalAccount": ctx.account}}}]})


def _code(fn) -> str:
    """The error code fn() raises, or "" when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return ""


def _drop_domain(osc, name):
    """Delete if it exists. The delete is asynchronous and nothing here depends on its completion
    (no VPC, no ENIs), so the teardown does not wait for the domain to vanish."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"domain {name}: {exc}") from exc


def _create(ctx, osc, name, **overrides):
    """CreateDomain with the delete registered BEFORE the create."""
    ctx.on_cleanup(lambda: _drop_domain(osc, name))
    kw = {**_SHAPE, "DomainName": name, "AccessPolicies": _policy(ctx, name), **overrides}
    return osc.create_domain(**kw)["DomainStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
