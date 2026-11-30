"""server-side-network-policy-enforces-vpc-only-access."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from behavioral_harness import tags

CHECK = "server-side-network-policy-enforces-vpc-only-access"
GROUP = "server-side"
SERVICES = ["opensearchserverless"]


@tags("axis:rejection", "cap:c4", "cap:c7", "concern:negative-classes", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A network policy restricting a collection to one managed VPC endpoint blocks a correctly signed
    request from outside it, and lifting the restriction restores the identical request; the same call
    succeeding first through the runner's endpoint isolates the network policy as the only change."""
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection
    from opensearchpy.exceptions import TransportError

    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    osc = ctx.client("opensearchserverless")
    sts = ctx.client("sts")

    # An interface-endpoint teardown can outlast the cleanup budget and leave this check's tagged
    # VPC behind, holding the account's 5-per-region VPC quota: reclaim those (this tag only) first.
    _reclaim_stale_vpcs(ec2, osc)

    # A VPC of the check's own for the blocked leg's endpoint: OpenSearch Serverless allows only one
    # VPC endpoint per VPC, and the run's network already holds the runner's endpoint.
    try:
        vpc_id = ec2.create_vpc(
            CidrBlock="10.201.0.0/24",
            TagSpecifications=[
                {
                    "ResourceType": "vpc",
                    "Tags": [{"Key": _VPC_TAG_KEY, "Value": _VPC_TAG_VALUE}],
                }
            ],
        )["Vpc"]["VpcId"]
    except ClientError as exc:

        raise AssertionError(f"cannot create a VPC in this environment: {exc}")
    ctx.on_cleanup(lambda: _teardown(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc_id)))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    az = ec2.describe_availability_zones(
        Filters=[{"Name": "region-name", "Values": [ctx.region]}]
    )["AvailabilityZones"][0]["ZoneName"]
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.201.0.0/25",
        AvailabilityZone=az,
        TagSpecifications=[
            {
                "ResourceType": "subnet",
                "Tags": [{"Key": _VPC_TAG_KEY, "Value": _VPC_TAG_VALUE}],
            }
        ],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: _delete_net(ec2, "delete_subnet", SubnetId=subnet_id)))

    collection_name = ctx.unique_name("sim2real-netpol-")
    vpce_name = ctx.unique_name("sim2real-vpce-")
    net_policy_name = _short_name(ctx, "sim2real-netpol-")
    access_policy_name = _short_name(ctx, "sim2real-dap-")

    vpce_id = osc.create_vpc_endpoint(
        name=vpce_name, vpcId=vpc_id, subnetIds=[subnet_id]
    )["createVpcEndpointDetail"]["id"]

    def _cleanup_vpce():
        _teardown(lambda: osc.delete_vpc_endpoint(id=vpce_id))
        _wait_vpc_endpoint_removed(osc, vpce_id, timeout_s=250)

    ctx.on_cleanup(_cleanup_vpce)
    _wait_vpc_endpoint_active(osc, vpce_id, timeout_s=_capped(ctx, 900.0))

    # The endpoint the in-VPC runner's own requests reach the collection through.
    runner_vpce_id = _runner_vpc_endpoint(ctx, ec2, osc)

    # A data access grant for the calling principal, so a missing grant can never masquerade
    # as network enforcement -- the only thing that flips between the two legs below is the
    # network policy.
    principal = _caller_principal_arn(sts)
    access_policy_doc = [
        {
            "Rules": [
                {
                    "ResourceType": "collection",
                    "Resource": [f"collection/{collection_name}"],
                    "Permission": [
                        "aoss:CreateCollectionItems",
                        "aoss:DescribeCollectionItems",
                        "aoss:UpdateCollectionItems",
                    ],
                },
                {
                    "ResourceType": "index",
                    "Resource": [f"index/{collection_name}/*"],
                    "Permission": [
                        "aoss:CreateIndex",
                        "aoss:DescribeIndex",
                        "aoss:UpdateIndex",
                        "aoss:DeleteIndex",
                        "aoss:ReadDocument",
                        "aoss:WriteDocument",
                    ],
                },
            ],
            "Principal": [principal],
        }
    ]
    osc.create_access_policy(type="data", name=access_policy_name, policy=json.dumps(access_policy_doc))
    ctx.on_cleanup(lambda: _teardown(lambda: osc.delete_access_policy(type="data", name=access_policy_name)))

    net_policy_runner_doc = [
        {
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{collection_name}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [runner_vpce_id],
        }
    ]
    created_policy = osc.create_security_policy(
        type="network", name=net_policy_name, policy=json.dumps(net_policy_runner_doc)
    )["securityPolicyDetail"]
    policy_version = created_policy["policyVersion"]
    ctx.on_cleanup(lambda: _teardown(lambda: osc.delete_security_policy(type="network", name=net_policy_name)))

    collection_id = osc.create_collection(
        name=collection_name,
        type="SEARCH",
        standbyReplicas="DISABLED",
        encryptionConfig={"aWSOwnedKey": True},
        tags=[{"key": "sim2real", "value": "server-side-network-policy-vpc-only"}],
    )["createCollectionDetail"]["id"]

    def _cleanup_collection():
        _teardown(lambda: osc.delete_collection(id=collection_id))
        _wait_collection_removed(osc, collection_id, timeout_s=600)

    ctx.on_cleanup(_cleanup_collection)
    _wait_collection_active(osc, collection_id, timeout_s=_capped(ctx, 600.0))

    endpoint = osc.batch_get_collection(ids=[collection_id])["collectionDetails"][0]["collectionEndpoint"]
    host = endpoint.replace("https://", "").replace("http://", "").rstrip("/")

    # The SAME identity `osc` itself signs with -- never a bare boto3.Session(), which would
    # resolve the ambient credential chain and sign as a different principal than the one the
    # data access policy above actually grants.
    credentials = osc._request_signer._credentials
    auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
    probe_index = ctx.unique_name("sim2real-netpolidx-")
    url, route = ctx.endpoint_route(host)
    target = urlsplit(url)
    secure = target.scheme == "https"
    verify = ctx.http_verify

    def _probe():
        # A brand-new client (and TCP/TLS connection) per attempt -- reusing one connection
        # across the network-policy flip risks a stale, already-authorized connection masking
        # whether the SERVICE re-evaluates the policy, which is exactly what this check exists
        # to observe. HEAD /{index} is a data-plane operation OpenSearch Serverless actually
        # supports (unlike GET /, which 404s regardless of auth or network policy); it never
        # raises for a merely-absent index, only for a transport/authorization failure, so "no
        # exception" is the reachability signal, independent of the boolean it returns.
        client = OpenSearch(
            hosts=[{"host": target.hostname, "port": target.port or (443 if secure else 80)}],
            http_auth=auth,
            use_ssl=secure,
            verify_certs=verify is not False,
            ca_certs=verify if isinstance(verify, str) else None,
            headers=route,
            connection_class=RequestsHttpConnection,
            timeout=10,
        )
        client.indices.exists(index=probe_index)

    # Positive control: under a policy admitting the runner's endpoint, with a data-access grant, the
    # signed call must succeed. The bounded retry absorbs policy-propagation latency, not
    # transport flakiness -- a permanent failure here means the test setup itself is broken,
    # not that enforcement works, so it raises rather than being read as "blocked".
    control_s = _capped(ctx, 180.0)
    control_started = time.monotonic()
    last_exc: Exception | None = None
    while time.monotonic() - control_started < control_s:
        try:
            _probe()
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            time.sleep(2)
    if last_exc is not None:
        raise AssertionError(
            "positive control failed: a signed request under a network policy admitting the runner's "
            f"VPC endpoint never succeeded within {control_s:.0f}s -- last error: {type(last_exc).__name__}: {last_exc}"
        )
    # Break exactly one thing: narrow the network policy to the check's own VPC endpoint only.
    net_policy_vpc_doc = [
        {
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{collection_name}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
        }
    ]
    updated_policy = osc.update_security_policy(
        type="network",
        name=net_policy_name,
        policyVersion=policy_version,
        policy=json.dumps(net_policy_vpc_doc),
    )["securityPolicyDetail"]
    policy_version = updated_policy["policyVersion"]

    # A network POLICY CHANGE propagates on its own schedule, unrelated to the sub-second
    # transport latency of any single data-plane call -- so the window here is a generous,
    # fixed ceiling for propagation, not a multiple of the positive control's own latency.
    window_s = _capped(ctx, 300.0)
    break_started = time.monotonic()
    blocked_exc: Exception | None = None
    while time.monotonic() - break_started < window_s:
        try:
            _probe()
        except Exception as exc:
            blocked_exc = exc
            break
        time.sleep(2)

    assert blocked_exc is not None, (
        "a correctly SigV4-signed request from outside the allowlisted VPC endpoint still "
        f"succeeded after {window_s:.0f}s -- the VPC-only network policy was not enforced"
    )
    status_code = getattr(blocked_exc, "status_code", None)
    assert isinstance(blocked_exc, TransportError) and status_code in (401, 403), (
        "expected the VPC-only network policy to refuse the out-of-VPC request with a "
        f"401/403 from the service, got {type(blocked_exc).__name__} "
        f"(status_code={status_code}): {blocked_exc}"
    )

    # Restore: admit the runner's endpoint again and demand the identical call succeeds again.
    restored_policy = osc.update_security_policy(
        type="network",
        name=net_policy_name,
        policyVersion=policy_version,
        policy=json.dumps(net_policy_runner_doc),
    )["securityPolicyDetail"]
    policy_version = restored_policy["policyVersion"]

    restore_s = _capped(ctx, 180.0)
    restore_started = time.monotonic()
    restored = False
    last_restore_exc: Exception | None = None
    while time.monotonic() - restore_started < restore_s:
        try:
            _probe()
            restored = True
            break
        except Exception as exc:
            last_restore_exc = exc
            time.sleep(2)
    assert restored, (
        "re-admitting the runner's VPC endpoint did not restore access via the identical call "
        f"within {restore_s:.0f}s -- last error: "
        f"{type(last_restore_exc).__name__ if last_restore_exc else None}: {last_restore_exc}"
    )


def _capped(ctx, window_s: float) -> float:
    """``window_s``, capped by the check's remaining time so a window ends with its own message."""
    left = ctx.time_left()
    return window_s if left is None else min(window_s, left)


_VPC_TAG_KEY = "sim2real"
_VPC_TAG_VALUE = "server-side-network-policy-vpc-only"


def _reclaim_stale_vpcs(ec2, osc, timeout_s=180, interval_s=2):
    stale_vpc_ids = {
        v["VpcId"]
        for v in ec2.describe_vpcs(
            Filters=[{"Name": f"tag:{_VPC_TAG_KEY}", "Values": [_VPC_TAG_VALUE]}]
        )["Vpcs"]
    }
    if not stale_vpc_ids:
        return

    endpoint_ids = []
    next_token = None
    while True:
        kwargs = {"nextToken": next_token} if next_token else {}
        resp = osc.list_vpc_endpoints(**kwargs)
        endpoint_ids.extend(s["id"] for s in resp.get("vpcEndpointSummaries", []))
        next_token = resp.get("nextToken")
        if not next_token:
            break

    stale_vpce_ids = []
    for i in range(0, len(endpoint_ids), 20):
        batch = endpoint_ids[i : i + 20]
        if not batch:
            continue
        for detail in osc.batch_get_vpc_endpoint(ids=batch).get("vpcEndpointDetails", []):
            if detail.get("vpcId") in stale_vpc_ids:
                stale_vpce_ids.append(detail["id"])

    for vpce_id in stale_vpce_ids:
        _error_code(lambda vpce_id=vpce_id: osc.delete_vpc_endpoint(id=vpce_id))
    for vpce_id in stale_vpce_ids:
        _wait_vpc_endpoint_removed(osc, vpce_id, timeout_s=timeout_s, interval_s=interval_s, must_finish=False)

    for vpc_id in stale_vpc_ids:
        for subnet in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"]:
            _error_code(lambda sid=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=sid))
        _error_code(lambda vpc_id=vpc_id: ec2.delete_vpc(VpcId=vpc_id))


def _short_name(ctx, prefix, maxlen=32):
    name = ctx.unique_name(prefix)
    if len(name) <= maxlen:
        return name
    return name[: maxlen - 1].rstrip("-") + "z"


def _error_code(fn):
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return None


# The not-found codes of this check's teardown deletes: an already-absent resource is done.
_GONE_CODES = {
    "ResourceNotFoundException", "InvalidVpcID.NotFound", "InvalidSubnetID.NotFound", "InvalidGroup.NotFound",
}


def _teardown(fn, timeout_s=120.0):
    """Teardown call: an absent resource is done, ConflictException (a resource still CREATING)
    is retried every 2 s to the deadline, and every other error raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE_CODES:
                return
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _caller_principal_arn(sts) -> str:
    arn = sts.get_caller_identity()["Arn"]
    if ":assumed-role/" in arn:
        account = arn.split(":")[4]
        role_name = arn.split("assumed-role/", 1)[1].split("/")[0]
        return f"arn:aws:iam::{account}:role/{role_name}"
    return arn


def _runner_vpc_endpoint(ctx, ec2, osc) -> str:
    """An ACTIVE VPC endpoint in the run's private subnets whose group admits only the in-VPC runner on
    443; teardown deletes it and waits until it is gone."""
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearchserverless VPC endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id)))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    vpce_id = osc.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-vpce-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids,
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _cleanup():
        _teardown(lambda: osc.delete_vpc_endpoint(id=vpce_id))
        _wait_vpc_endpoint_removed(osc, vpce_id, timeout_s=250)

    ctx.on_cleanup(_cleanup)
    _wait_vpc_endpoint_active(osc, vpce_id, timeout_s=_capped(ctx, 900.0))
    return vpce_id


def _wait_vpc_endpoint_active(osc, vpce_id, timeout_s=900, interval_s=2):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        details = osc.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails", [])
        if details:
            status = details[0]["status"]
            if status == "ACTIVE":
                return
            if status == "FAILED":
                raise AssertionError(f"VPC endpoint {vpce_id} entered FAILED state while creating")
        time.sleep(interval_s)
    raise AssertionError(f"VPC endpoint {vpce_id} never became ACTIVE within {timeout_s}s")


def _wait_vpc_endpoint_removed(osc, vpce_id, timeout_s=250, interval_s=2, must_finish=True):
    """Wait for the endpoint to go; past the timeout this run's own endpoint raises, while a stale one
    from an earlier run (must_finish=False) is left to the subnet delete."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        details = osc.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails", [])
        if not details:
            return
        time.sleep(interval_s)
    if must_finish:
        raise AssertionError(f"VPC endpoint {vpce_id} was never fully removed within {timeout_s}s")


def _wait_collection_active(osc, collection_id, timeout_s=600, interval_s=2):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        details = osc.batch_get_collection(ids=[collection_id]).get("collectionDetails", [])
        if details:
            status = details[0]["status"]
            if status == "ACTIVE":
                return
            if status == "FAILED":
                raise AssertionError(f"collection {collection_id} entered FAILED state while creating")
        time.sleep(interval_s)
    raise AssertionError(f"collection {collection_id} never became ACTIVE within {timeout_s}s")


def _wait_collection_removed(osc, collection_id, timeout_s=600, interval_s=2):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        details = osc.batch_get_collection(ids=[collection_id]).get("collectionDetails", [])
        if not details:
            return
        time.sleep(interval_s)
    raise AssertionError(f"collection {collection_id} was never fully removed within {timeout_s}s")


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes asynchronously: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. So wait (bounded) for the
# resource's ENIs to go, retry DependencyViolation inside the same window, and raise a final failure
# naming the ENIs still attached; every other error propagates. The window is shared by all of one
# check's network deletes and fits the suite's cleanup budget.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(2)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
