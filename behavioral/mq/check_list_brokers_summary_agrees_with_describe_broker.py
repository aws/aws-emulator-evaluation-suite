"""list-brokers-summary-agrees-with-describe-broker."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-brokers-summary-agrees-with-describe-broker"
GROUP = "state"
SERVICES = ["mq"]

# An ActiveMQ single-instance broker takes up to about 20 minutes to run and about 10 to delete.
_RUNNING_BUDGET_S = 1500.0
_GONE_BUDGET_S = 1200.0
_LISTED_BUDGET_S = 120.0
_TEARDOWN_BUDGET_S = 800.0
_SHARED = (
    "BrokerArn", "BrokerId", "BrokerName", "BrokerState",
    "Created", "DeploymentMode", "EngineType", "HostInstanceType",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - reserve_s))


def _pause(step: int) -> None:
    """Back off from 2 s to 30 s between reads, so a long provisioning wait stays a few dozen calls."""
    time.sleep(min(30.0, 2.0 * 2 ** min(step, 4)))


def _until_running(mq, broker_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    for step in range(10_000):
        seen = mq.describe_broker(BrokerId=broker_id)
        if seen["BrokerState"] == "RUNNING":
            return seen
        if seen["BrokerState"] == "CREATION_FAILED":
            raise AssertionError(f"broker creation failed: {seen.get('BrokerState')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"broker still {seen['BrokerState']!r} after {budget_s}s")
        _pause(step)
    raise AssertionError("unreachable")


def _summary(mq, broker_id: str, budget_s: float) -> dict:
    """The broker's ListBrokers item, paging five at a time, read until it is listed RUNNING."""
    deadline = time.monotonic() + budget_s
    for step in range(10_000):
        found = None
        token = None
        while True:
            kwargs = {"MaxResults": 5, **({"NextToken": token} if token else {})}
            page = mq.list_brokers(**kwargs)
            for item in page["BrokerSummaries"]:
                if item["BrokerId"] == broker_id:
                    found = item
            token = page.get("NextToken")
            if not token:
                break
        if found is not None and found.get("BrokerState") == "RUNNING":
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"ListBrokers never listed the broker RUNNING; last item {found!r}")
        _pause(step)
    raise AssertionError("unreachable")


def _until_gone(mq, broker_id: str, budget_s: float) -> tuple[str, str]:
    deadline = time.monotonic() + budget_s
    for step in range(10_000):
        try:
            state = mq.describe_broker(BrokerId=broker_id)["BrokerState"]
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"broker still {state!r} {budget_s}s after DeleteBroker")
        _pause(step)
    raise AssertionError("unreachable")


def _drop_default_configuration(mq, broker_name: str) -> None:
    """Delete the configuration CreateBroker made for the broker; it outlives the broker."""
    wanted = f"{broker_name}-configuration"
    token = None
    while True:
        page = mq.list_configurations(MaxResults=100, **({"NextToken": token} if token else {}))
        for cfg in page["Configurations"]:
            if cfg["Name"] == wanted:
                _teardown(lambda c=cfg["Id"]: mq.delete_configuration(ConfigurationId=c),
                          "NotFoundException")()
        token = page.get("NextToken")
        if not token:
            return


def _drop_broker(mq, broker_id: str) -> None:
    _teardown(lambda: mq.delete_broker(BrokerId=broker_id), "NotFoundException")()
    _until_gone(mq, broker_id, _TEARDOWN_BUDGET_S)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A running broker's ListBrokers summary carries the same ARN, id, name, state, creation time,
    deployment mode, engine and instance type that DescribeBroker reports for it.
    """
    mq = ctx.client("mq")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mqsum-")
    login = ctx.unique_name("mqowner")[:40]

    ctx.on_cleanup(lambda: _drop_default_configuration(mq, name))
    created = mq.create_broker(
        BrokerName=name,
        DeploymentMode="SINGLE_INSTANCE",
        EngineType="ACTIVEMQ",
        HostInstanceType="mq.t3.micro",
        PubliclyAccessible=False,
        AutoMinorVersionUpgrade=True,
        SubnetIds=[net.subnet_ids[0]],
        SecurityGroups=[net.security_group_id],
        Users=[{"Username": login, "Password": "Quiet-Harbor-Lantern-48"}],
        Tags={"sim2real": CHECK},
    )
    broker_id = created["BrokerId"]
    ctx.on_cleanup(lambda: _drop_broker(mq, broker_id))
    assert re.fullmatch(r"b-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", broker_id), (
        f"CreateBroker returned a broker id of unexpected shape: {broker_id!r}"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:mq:{re.escape(ctx.region)}:{ctx.account}:broker:{re.escape(name)}:{broker_id}",
        created["BrokerArn"],
    ), f"CreateBroker returned an ARN of unexpected shape: {created['BrokerArn']!r}"

    _until_running(mq, broker_id, _cap(ctx, _RUNNING_BUDGET_S, 900.0))
    item = _summary(mq, broker_id, _cap(ctx, _LISTED_BUDGET_S, 700.0))
    described = mq.describe_broker(BrokerId=broker_id)

    missing = [k for k in _SHARED if k not in item]
    assert not missing, f"the ListBrokers item lacks {missing!r}: {sorted(item)!r}"
    differ = {k: (item[k], described.get(k)) for k in _SHARED if item[k] != described.get(k)}
    assert not differ, f"ListBrokers and DescribeBroker disagree on (list, describe): {differ!r}"
    assert (item["BrokerName"], item["BrokerArn"], item["DeploymentMode"], item["HostInstanceType"]) == (
        name, created["BrokerArn"], "SINGLE_INSTANCE", "mq.t3.micro"
    ), f"the listed broker does not carry what CreateBroker was given: {item!r}"

    mq.delete_broker(BrokerId=broker_id)
    gone = _until_gone(mq, broker_id, _cap(ctx, _GONE_BUDGET_S, 30.0))
    assert gone == (
        "NotFoundException",
        f"Cannot find broker ID [{broker_id}]. Verify that your broker exists or check broker permissions.",
    ), f"DescribeBroker on the deleted broker answered {gone!r}"
    _drop_default_configuration(mq, name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
