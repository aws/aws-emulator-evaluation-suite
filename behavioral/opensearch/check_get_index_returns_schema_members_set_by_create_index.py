"""get-index-returns-schema-members-set-by-create-index."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-index-returns-schema-members-set-by-create-index"
GROUP = "index"
SERVICES = ["opensearch"]

ENGINE_VERSION = "OpenSearch_2.19"
_FEATURES = "features.opensearchservice.amazonaws.com"

_FIELDS = {
    "sku": {"type": "keyword"},
    "quantity": {"type": "integer"},
    "shipped_on": {"type": "date", "format": "yyyy-MM-dd"},
}
_SETTINGS = {"index": {"number_of_shards": 2, "number_of_replicas": 0}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_domain(aos, domain: str) -> None:
    """DeleteDomain, then poll DescribeDomain until it is not found: its network interfaces hold the group."""
    aos.delete_domain(DomainName=domain)
    deadline = time.monotonic() + 1500.0
    pause = 2.0
    while time.monotonic() < deadline:
        aos.describe_domain(DomainName=domain)  # raises ResourceNotFoundException once it is gone
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"domain {domain!r} was still being deleted when the wait ended")


def _delete_group(ec2, group_id: str) -> None:
    """DeleteSecurityGroup once no network interface uses the group any more."""
    deadline = time.monotonic() + 600.0
    pause = 2.0
    flt = [{"Name": "group-id", "Values": [group_id]}]
    while ec2.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]:
        if time.monotonic() >= deadline:
            raise AssertionError(f"network interfaces still use {group_id!r}; the group was not deleted")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    ec2.delete_security_group(GroupId=group_id)


def _active(aos, domain: str, ctx) -> dict:
    """DescribeDomain once the domain is created, has its VPC endpoint and is not processing."""
    left = ctx.time_left()
    deadline = time.monotonic() + (left - 120 if left is not None else 1500.0)
    last = None
    pause = 2.0
    while time.monotonic() < deadline:
        last = aos.describe_domain(DomainName=domain)["DomainStatus"]
        if last.get("Created") and not last.get("Processing") and (last.get("Endpoint") or last.get("Endpoints")):
            return last
        # Provisioning takes minutes; back off to keep the read count small.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"domain never became active; last Processing={last and last.get('Processing')!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetIndex returns each mapping property and index setting that CreateIndex set,
    with the value it was given.
    """
    aos = ctx.client("opensearch")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    domain = ctx.unique_name("sim2real-gix-")[:28].rstrip("-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "es:*",
            "Resource": f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{domain}/*",
        }],
    }
    # The domain sits in a VPC behind a group with no inbound rule; it is reached only via the API.
    ec2 = ctx.client("ec2")
    net = ctx.network()
    group_id = ec2.create_security_group(
        GroupName=domain,
        Description="sim2real search domain with no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": domain}],
        }],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_group(ec2, group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"security group id {group_id!r}"
    status = aos.create_domain(
        DomainName=domain,
        VPCOptions={"SubnetIds": [net.subnet_ids[0]], "SecurityGroupIds": [group_id]},
        EngineVersion=ENGINE_VERSION,
        ClusterConfig={
            "InstanceType": "t3.small.search",
            "InstanceCount": 1,
            "DedicatedMasterEnabled": False,
            "ZoneAwarenessEnabled": False,
        },
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        AccessPolicies=json.dumps(policy),
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )["DomainStatus"]
    ctx.on_cleanup(_teardown(lambda: _delete_domain(aos, domain), "ResourceNotFoundException"))
    arn_shape = rf"arn:aws[a-z-]*:es:{re.escape(ctx.region)}:{ctx.account}:domain/{domain}"
    assert re.fullmatch(arn_shape, status["ARN"]), f"CreateDomain ARN {status['ARN']!r}"
    _active(aos, domain, ctx)

    # On a VPC domain the index operations run only once the features principal is authorized.
    granted = aos.authorize_vpc_endpoint_access(DomainName=domain, Service=_FEATURES)
    ctx.on_cleanup(_teardown(
        lambda: aos.revoke_vpc_endpoint_access(DomainName=domain, Service=_FEATURES),
        "ResourceNotFoundException",
    ))
    principal = granted["AuthorizedPrincipal"]
    expected_principal = {"PrincipalType": "AWS Service", "Principal": _FEATURES}
    got_principal = {k: principal.get(k) for k in expected_principal}
    assert got_principal == expected_principal, f"AuthorizeVpcEndpointAccess returned {principal!r}"

    index = "sim2real-orders"
    schema = {"mappings": {"properties": _FIELDS}, "settings": _SETTINGS}
    created = aos.create_index(DomainName=domain, IndexName=index, IndexSchema=schema)
    ctx.on_cleanup(
        _teardown(lambda: aos.delete_index(DomainName=domain, IndexName=index),
                  "ResourceNotFoundException")
    )
    assert created["Status"] == "CREATED", f"CreateIndex status {created['Status']!r}"

    returned_schema = aos.get_index(DomainName=domain, IndexName=index)["IndexSchema"]
    # GetIndex answers in the engine's own form, keyed by the index name.
    assert isinstance(returned_schema, dict) and list(returned_schema) == [index], (
        f"GetIndex IndexSchema is not keyed by {index!r}: {json.dumps(returned_schema)[:1500]}"
    )
    got = returned_schema[index]
    assert "mappings" in got and "settings" in got, f"GetIndex schema: {json.dumps(got)[:1500]}"
    props = got["mappings"]["properties"]
    for field, spec in _FIELDS.items():
        returned = props.get(field)
        assert returned is not None, f"GetIndex has no mapping for {field!r}: {sorted(props)!r}"
        wrong = {k: (v, returned.get(k)) for k, v in spec.items() if returned.get(k) != v}
        assert not wrong, f"mapping for {field!r} differs (set, returned): {wrong!r}"
    index_settings = got["settings"]["index"]
    # OpenSearch reports numeric index settings as strings.
    wrong = {
        k: (v, index_settings.get(k))
        for k, v in _SETTINGS["index"].items()
        if index_settings.get(k) != str(v)
    }
    assert not wrong, f"index settings differ (set, returned): {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
