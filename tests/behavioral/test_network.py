"""A check's network carries private subnets and the runner's group when a ``net:private`` check
asks for them, and its teardown deletes them before the VPC; ``ctx.private_ingress`` admits only
the runner's group; ``ctx.dns_exchange`` refuses a malformed query or an unknown vantage; the
test's teardown budget caps how long a network the emulator still holds is retried."""

import itertools

import pytest
from botocore.exceptions import ClientError

from fidelity_tests_runner.behavioral import network as net
from fidelity_tests_runner.behavioral.context import FIXED_CREDS, Context
from fidelity_tests_runner.behavioral.network import Networks

ENDPOINT = "http://127.0.0.1:9"


class _FakeEc2:
    """Answers the calls a network makes with fresh ids and records every call."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self._ids = itertools.count(1)

    def _id(self, prefix: str) -> str:
        return f"{prefix}-{next(self._ids):08x}"

    def __getattr__(self, name):
        def call(**kwargs):
            self.calls.append((name, kwargs))
            if name == "create_vpc":
                return {"Vpc": {"VpcId": self._id("vpc")}}
            if name == "create_internet_gateway":
                return {"InternetGateway": {"InternetGatewayId": self._id("igw")}}
            if name == "describe_route_tables":
                return {"RouteTables": [{"RouteTableId": self._id("rtb")}]}
            if name == "describe_availability_zones":
                zones = ("us-east-1a", "us-east-1b")
                return {"AvailabilityZones": [{"ZoneName": z} for z in zones]}
            if name == "create_subnet":
                return {"Subnet": {"SubnetId": self._id("subnet")}}
            if name == "describe_security_groups":
                return {"SecurityGroups": [{"GroupId": self._id("sg")}]}
            if name == "create_route_table":
                return {"RouteTable": {"RouteTableId": self._id("rtb")}}
            if name == "create_security_group":
                return {"GroupId": self._id("sg")}
            return {}

        return call

    def get_waiter(self, _name):
        return type("W", (), {"wait": lambda self, **_: None})()

    def names(self) -> list[str]:
        return [name for name, _ in self.calls]


def test_a_network_has_no_private_subnets_unless_asked():
    ec2 = _FakeEc2()
    network = Networks().get("us-east-1", lambda: ec2)
    assert network.private_subnets == {}
    with pytest.raises(RuntimeError, match="net:private"):
        _ = network.private_subnet_ids
    assert "create_route_table" not in ec2.names()


def test_a_private_network_has_one_private_subnet_per_zone_on_a_local_only_table():
    ec2 = _FakeEc2()
    networks = Networks()
    public = networks.get("us-east-1", lambda: ec2)
    network = networks.get("us-east-1", lambda: ec2, private=True)
    assert network.vpc_id == public.vpc_id
    assert sorted(network.private_subnets) == sorted(network.subnets)
    private = [kw for name, kw in ec2.calls if name == "create_subnet"][len(network.subnets) :]
    assert [kw["CidrBlock"] for kw in private] == ["172.31.128.0/20", "172.31.144.0/20"]
    assert ec2.names().count("associate_route_table") == len(network.private_subnets)
    assert "create_route" not in ec2.names()[ec2.names().index("create_route_table") :]
    assert networks.get("us-east-1", lambda: ec2, private=True) == network


def test_the_runner_group_has_no_inbound_rule_and_teardown_deletes_it_first():
    ec2 = _FakeEc2()
    networks = Networks()
    group = networks.runner_security_group("us-east-1", lambda: ec2)
    assert group == networks.runner_security_group("us-east-1", lambda: ec2)
    assert ec2.names().count("create_security_group") == 1
    assert "authorize_security_group_ingress" not in ec2.names()
    ec2.calls.clear()
    assert networks.teardown() == []
    names = ec2.names()
    assert names[0] == "delete_security_group"
    assert names.count("delete_subnet") == 4
    assert names.index("delete_route_table") < names.index("delete_vpc")


def test_private_ingress_admits_only_the_runner_group():
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    ec2 = _FakeEc2()
    ctx._networks = Networks()
    ctx.client = lambda *_a, **_k: ec2
    rule = ctx.private_ingress(5432)
    assert rule["FromPort"] == rule["ToPort"] == 5432 and rule["IpProtocol"] == "tcp"
    assert "IpRanges" not in rule
    assert [p["GroupId"] for p in rule["UserIdGroupPairs"]] == [ctx.runner_security_group()]
    for port in (0, 65536, True, "5432"):
        with pytest.raises(ValueError, match="port"):
            ctx.private_ingress(port)


def test_a_net_private_check_gets_private_subnets_by_default():
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    ec2 = _FakeEc2()
    ctx.client = lambda *_a, **_k: ec2
    ctx.net_private = True
    assert ctx.network().private_subnets
    assert ctx.network(private=False).private_subnets  # already created, still served


def test_dns_exchange_refuses_a_malformed_query_or_an_unknown_vantage():
    ctx = Context(ENDPOINT, creds=FIXED_CREDS)
    query = bytes.fromhex("1234010000010000000000000378797a0000010001")
    ctx.dns_exchange(query, None, vantage="function", service="acm")
    with pytest.raises(ValueError, match="vantage"):
        ctx.dns_exchange(query, None, vantage="internet")
    with pytest.raises(ValueError, match="header"):
        ctx.dns_exchange(b"\x00" * 4, None, vantage="runner")
    with pytest.raises(ValueError, match="question"):
        ctx.dns_exchange(bytes(12), None, vantage="runner")


class _HeldEc2(_FakeEc2):
    """A VPC the emulator keeps holding: ``delete_vpc`` answers DependencyViolation."""

    def delete_vpc(self, **kwargs):
        self.calls.append(("delete_vpc", kwargs))
        raise ClientError(
            {"Error": {"Code": "DependencyViolation", "Message": "held"}}, "DeleteVpc"
        )


def test_the_teardown_budget_caps_how_long_a_held_network_is_retried(monkeypatch):
    waits: list[float] = []
    now = [0.0]

    def sleep(seconds):
        waits.append(seconds)
        now[0] += seconds

    monkeypatch.setattr(net.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(net.time, "sleep", sleep)
    ec2 = _HeldEc2()
    networks = Networks()
    vpc = networks.get("us-east-1", lambda: ec2).vpc_id
    (failure,) = networks.teardown(budget_s=25.0)
    assert vpc in failure and "DependencyViolation" in failure
    assert sum(waits) <= 30.0 < net.TEARDOWN_TIMEOUT_S


def test_a_network_teardown_retries_for_up_to_900_s_and_an_undo_for_30_s():
    assert net.TEARDOWN_TIMEOUT_S == 900.0
    assert net._UNDO_TIMEOUT_S == 30.0
