"""config-update-tracked-through-proxy-updates."""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'config-update-tracked-through-proxy-updates'
GROUP = 'proxy-updates'
SERVICES = ['elb-proxy']

_PROXY_BUDGET_S = 1500.0
_TEARDOWN_WAIT_S = 840.0
_TERMINAL_PROPAGATION = ("complete", "failed", "skipped", "cancelled")

_LISTENER_TEMPLATE = """static_resources:
  listeners:
  - name: plain_http
    address:
      socket_address:
        address: 0.0.0.0
        port_value: 80
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: plain_http
          route_config:
            name: fixed_reply
            virtual_hosts:
            - name: any_host
              domains: ["*"]
              routes:
              - match:
                  prefix: "/"
                direct_response:
                  status: 200
                  body:
                    inline_string: "{reply}"
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "elasticloadbalancing.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_LOGS_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [
            "arn:*:logs:*:*:log-group:/aws/elb-proxy/*",
            "arn:*:logs:*:*:log-group:/aws/elb-proxy/*:log-stream:*",
        ],
    }],
}


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    cap = wanted_s if left is None else max(30.0, min(wanted_s, left - 120.0))
    return time.monotonic() + cap


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _proxy_or_none(epx, arn: str):
    try:
        return epx.get_proxy(proxyIdentifier=arn)
    except ClientError as exc:
        if _code(exc) == "ResourceNotFoundException":
            return None
        raise


def _wait_proxy_gone(epx, arn: str, until: float) -> None:
    """Polls GetProxy until the proxy reads not found, raising with its last status otherwise."""
    last = None
    while time.monotonic() < until:
        got = _proxy_or_none(epx, arn)
        if got is None:
            return
        last = got.get("status", {}).get("code")
        time.sleep(2)
    raise AssertionError(f"proxy {arn} still present with status {last!r} after the wait")


def _delete_proxy_and_wait(epx, arn: str, state: dict) -> None:
    """Waits out any in-progress transition, deletes the proxy and waits until it is gone."""
    until = time.monotonic() + _TEARDOWN_WAIT_S
    while time.monotonic() < until:
        got = _proxy_or_none(epx, arn)
        if got is None:
            state["proxy_gone"] = True
            return
        code = got.get("status", {}).get("code")
        if code not in ("create-in-progress", "update-in-progress", "cancel-update-in-progress"):
            break
        time.sleep(2)
    if code != "delete-in-progress":
        try:
            epx.delete_proxy(proxyIdentifier=arn)
        except ClientError as exc:
            if _code(exc) != "ResourceNotFoundException":
                raise
    _wait_proxy_gone(epx, arn, until)
    state["proxy_gone"] = True


def _require_proxy_gone(state: dict, what: str) -> None:
    if state.get("proxy_created") and not state.get("proxy_gone"):
        raise AssertionError(f"left {what} in place: the proxy using it was not confirmed deleted")


def _wait_enis_released(ec2, name: str, value: str, until: float) -> None:
    """Polls until no network interface remains on the subnet or security group."""
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": name, "Values": [value]}])["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > until:
            states = sorted({e["Status"] for e in enis})
            raise AssertionError(f"{len(enis)} interface(s) {states} still on {value}")
        time.sleep(2)


def _delete_network_piece(ec2, kind: str, ident: str, state: dict, delete) -> None:
    _require_proxy_gone(state, f"{kind} {ident}")
    until = time.monotonic() + 300.0
    _wait_enis_released(ec2, "subnet-id" if kind == "subnet" else "group-id", ident, until)
    try:
        delete()
    except ClientError as exc:
        if _code(exc) not in ("InvalidSubnetID.NotFound", "InvalidGroup.NotFound"):
            raise


def _delete_vpc(ec2, vpc_id: str, state: dict) -> None:
    _require_proxy_gone(state, f"vpc {vpc_id}")
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if _code(exc) != "InvalidVpcID.NotFound":
            raise


def _delete_role(iam, role: str, state: dict) -> None:
    _require_proxy_gone(state, f"role {role}")
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName="proxy-logs"),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if _code(exc) != "NoSuchEntity":
                raise


def _network(ctx, ec2, state: dict, name: str):
    """A VPC with two subnets in two zones and an ingress-free security group, all its own."""
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.40.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_vpc(ec2, v, state))
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the Region offers {zones!r}; a proxy needs two zones"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.40.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_network_piece(
            ec2, "subnet", s, state, lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real proxy group, no ingress", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg_id: _delete_network_piece(
        ec2, "security-group", g, state, lambda: ec2.delete_security_group(GroupId=g)))
    return vpc_id, subnets, sg_id


def _proxy_role(ctx, iam, state: dict, name: str) -> str:
    created = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description="sim2real proxy role", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda r=name: _delete_role(iam, r, state))
    iam.put_role_policy(RoleName=name, PolicyName="proxy-logs",
                        PolicyDocument=json.dumps(_LOGS_POLICY))
    return created["Role"]["Arn"]


def _versions(epx) -> list[str]:
    out, token = [], None
    while True:
        kwargs = {"type": "envoy", **({"nextToken": token} if token else {})}
        page = epx.list_proxy_versions(**kwargs)
        for item in page["items"]:
            assert item["type"] == "envoy", f"ListProxyVersions(envoy) returned {item!r}"
            out.append(item["version"])
        token = page.get("nextToken")
        if not token:
            return out


def _updates(epx, arn: str) -> list[dict]:
    out, token = [], None
    while True:
        kwargs = {"proxyIdentifier": arn, **({"nextToken": token} if token else {})}
        page = epx.list_proxy_updates(**kwargs)
        out.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return out


def _listed_arns(epx) -> set[str]:
    arns, token = set(), None
    while True:
        page = epx.list_proxies(**({"nextToken": token} if token else {}))
        arns.update(p.get("arn") for p in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return arns


def _settle_update(epx, arn: str, update_id: str, until: float) -> dict:
    """Polls GetProxyUpdate until the update's propagation reaches a terminal status."""
    got = None
    while time.monotonic() < until:
        got = epx.get_proxy_update(proxyIdentifier=arn, updateIdentifier=update_id)
        if got["state"]["propagationStatus"] in _TERMINAL_PROPAGATION:
            return got
        time.sleep(2)
    raise AssertionError(f"update did not settle in time; last read {got!r}")


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create_proxy(epx, until: float, **kwargs):
    """CreateProxy, retried with one client token while a new role's trust propagates."""
    attempt = 0
    while True:
        try:
            return epx.create_proxy(**kwargs)
        except ClientError as exc:
            attempt += 1
            if (_code(exc) not in ("AccessDeniedException", "ValidationException")
                    or "role" not in exc.response["Error"].get("Message", "").lower()
                    or attempt >= 8 or time.monotonic() > until):
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Configuration updates to a proxy of a listed version carry the new file's hash into
    GetProxyUpdate and, once complete, GetProxy, and list newest first; later tags merge with
    create-time tags; once deleted the proxy and its updates read not found.
    """
    epx = ctx.client("elb-proxy")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    state: dict = {}
    name = ctx.unique_name("sim2real-epx-")
    until = _deadline(ctx, _PROXY_BUDGET_S)

    versions = _versions(epx)
    assert versions, "ListProxyVersions(envoy) listed no version"
    bad = [v for v in versions if not re.fullmatch(r"\d+\.\d+", v)]
    assert not bad, f"versions not in major.minor form: {bad!r}"
    version = max(versions, key=lambda v: tuple(int(p) for p in v.split(".")))

    vpc_id, subnets, sg_id = _network(ctx, ec2, state, name)
    role_arn = _proxy_role(ctx, iam, state, name)
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"CreateRole returned {role_arn!r}")

    first = _LISTENER_TEMPLATE.format(reply="first configuration").encode()
    second = _LISTENER_TEMPLATE.format(reply="second configuration").encode()
    third = _LISTENER_TEMPLATE.format(reply="third configuration").encode()
    created = _create_proxy(
        epx, until,
        name=name, type="envoy", proxyVersion=version, roleArn=role_arn,
        configuration={"configurationFile": {"configurationBytes": first}},
        networkConfiguration={
            "ipConfiguration": {"ipAddressingConfiguration": {
                "ipv4Addressability": "internal", "ipv6Addressability": "off"}},
            "vpcConfiguration": {
                "subnets": [{"subnetId": s} for s in subnets],
                "securityGroups": [{"securityGroupId": sg_id}],
            },
        },
        tags={"sim2real": CHECK, "stage": "initial"},
        clientToken=str(uuid.uuid4()),
    )
    arn = created["arn"]
    state["proxy_created"] = True
    ctx.on_cleanup(lambda a=arn: _delete_proxy_and_wait(epx, a, state))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"proxy/{re.escape(name)}:[a-zA-Z0-9]+", arn), f"CreateProxy returned arn {arn!r}"
    assert (created["name"], created["type"], created["proxyVersion"], created["roleArn"]) == (
        name, "envoy", version, role_arn), f"CreateProxy echoed {created!r}"
    first_hash = hashlib.sha256(first).hexdigest()
    assert created["configurationMetadata"]["configFileHash"] == first_hash, (
        f"configFileHash {created['configurationMetadata']!r}, expected {first_hash!r}")

    status = None
    while time.monotonic() < until:
        proxy = epx.get_proxy(proxyIdentifier=arn)
        status = proxy["status"]["code"]
        if status in ("active", "create-failed"):
            break
        time.sleep(2)
    assert status == "active", f"proxy settled at {status!r}, expected 'active'"
    assert proxy["proxyVersion"] == version, f"GetProxy proxyVersion {proxy['proxyVersion']!r}"
    vpc_conf = proxy["networkConfiguration"]["vpcConfiguration"]
    assert vpc_conf["vpcId"] == vpc_id, f"GetProxy vpcId {vpc_conf['vpcId']!r}, expected {vpc_id!r}"
    placed = sorted(z["subnetId"] for z in vpc_conf["availabilityZones"])
    assert placed == sorted(subnets), f"proxy placed in {placed!r}, expected {sorted(subnets)!r}"
    assert proxy["configurationMetadata"]["configFileHash"] == first_hash, (
        f"active proxy reports {proxy['configurationMetadata']!r}, expected {first_hash!r}")

    epx.tag_resource(resourceArn=arn, tags={"team": "edge"})
    wanted_tags = {"sim2real": CHECK, "stage": "initial", "team": "edge"}
    seen_tags = None
    while time.monotonic() < until:
        seen_tags = epx.list_tags_for_resource(resourceArn=arn)["tags"]
        if seen_tags == wanted_tags:
            break
        time.sleep(2)
    assert seen_tags == wanted_tags, f"tags read back {seen_tags!r}, expected {wanted_tags!r}"

    updated = epx.update_proxy_configuration(
        proxyIdentifier=arn, configurationFile={"configurationBytes": second})
    update_id = updated["updateId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", update_id), f"updateId {update_id!r}"
    second_hash = hashlib.sha256(second).hexdigest()
    assert updated["configurationMetadata"]["configFileHash"] == second_hash, (
        f"update returned metadata {updated['configurationMetadata']!r}, expected {second_hash!r}")

    listed = []
    while time.monotonic() < until:
        listed = _updates(epx, arn)
        if any(u["updateId"] == update_id for u in listed):
            break
        time.sleep(2)
    entry = next((u for u in listed if u["updateId"] == update_id), None)
    assert entry is not None, f"ListProxyUpdates never listed the update: {listed!r}"
    assert entry["type"] == "update-proxy-configuration", f"listed {entry!r}"

    got = _settle_update(epx, arn, update_id, until)
    assert (got["state"]["validationStatus"], got["state"]["propagationStatus"]) == (
        "valid", "complete"), f"update settled at {got['state']!r}"
    assert (got["proxyArn"], got["updateId"]) == (arn, update_id), (
        f"GetProxyUpdate named {got['proxyArn']!r} / {got['updateId']!r}")
    new_meta = got["details"]["configuration"]["newConfigurationMetadata"]
    assert new_meta["configFileHash"] == second_hash, f"update details carry {new_meta!r}"
    assert got["submittedAt"] <= got["validatedAt"] <= got["completedAt"], (
        f"update times out of order: {got['submittedAt']!r}, {got['validatedAt']!r}, "
        f"{got['completedAt']!r}")
    settled = next(u for u in _updates(epx, arn) if u["updateId"] == update_id)
    assert (settled["validationStatus"], settled["propagationStatus"]) == ("valid", "complete"), (
        f"listed update reads {settled!r}")
    applied = epx.get_proxy(proxyIdentifier=arn)["configurationMetadata"]["configFileHash"]
    assert applied == second_hash, f"GetProxy reports {applied!r} after the update, not {second_hash!r}"

    later = epx.update_proxy_configuration(
        proxyIdentifier=arn, configurationFile={"configurationBytes": third})
    later_id = later["updateId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{1,64}", later_id) and later_id != update_id, (
        f"second updateId {later_id!r}")
    third_hash = hashlib.sha256(third).hexdigest()
    ids = []
    while time.monotonic() < until:
        ids = [u["updateId"] for u in _updates(epx, arn)]
        if later_id in ids:
            break
        time.sleep(2)
    assert later_id in ids and ids.index(later_id) < ids.index(update_id), (
        f"ListProxyUpdates did not list the newer update before the older one: {ids!r}")
    done = _settle_update(epx, arn, later_id, until)
    assert (done["state"]["validationStatus"], done["state"]["propagationStatus"]) == (
        "valid", "complete"), f"second update settled at {done['state']!r}"
    applied = epx.get_proxy(proxyIdentifier=arn)["configurationMetadata"]["configFileHash"]
    assert applied == third_hash, f"GetProxy reports {applied!r} after the update, not {third_hash!r}"

    _delete_proxy_and_wait(epx, arn, state)
    still_listed = True
    while time.monotonic() < until:
        still_listed = arn in _listed_arns(epx)
        if not still_listed:
            break
        time.sleep(2)
    assert not still_listed, "ListProxies still lists the deleted proxy"
    code, msg = _error(lambda: epx.list_proxy_updates(proxyIdentifier=arn))
    assert (code, msg) == ("ResourceNotFoundException", f"Proxy not found: {arn}"), (
        f"updates of a deleted proxy gave {code!r}: {msg!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
