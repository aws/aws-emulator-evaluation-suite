"""create-subscriber-grant-on-exact-subscriber-name-rejected-prefix-grant-allowed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-subscriber-grant-on-exact-subscriber-name-rejected-prefix-grant-allowed"
GROUP = "subscriber-authorization"
SERVICES = ["eventbridgev2", "iam"]

_BUS_READY_S = 90.0
_GONE_S = 120.0
_SUB_ARN = r"arn:[^:]+:events:{region}:{account}:subscriber/{name}/[a-z0-9]{{25}}"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(call) -> tuple[str, str]:
    """The refusal's (code, message); an accepted call raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the request was accepted, expected AccessDeniedException")


def _make_bus(ctx, ebv2, label: str) -> str:
    arn = ebv2.create_event_bus(
        Name=ctx.unique_name(f"sim2real-xsvc-{label}-"),
        ClientToken=ctx.unique_name("sim2real-tok-"),
        Tags={"sim2real": CHECK},
    )["EventBusArn"]
    ctx.on_cleanup(lambda a=arn: _drop_bus(ebv2, a))
    deadline = time.monotonic() + _BUS_READY_S
    while True:
        state = ebv2.describe_event_bus(EventBusArn=arn)["State"]
        if state == "ACTIVE":
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"bus {label} stayed {state!r} instead of ACTIVE")
        time.sleep(2)


def _drop_bus(ebv2, arn: str) -> None:
    """Delete a bus, waiting while a subscriber on it is still being removed."""
    for attempt in range(10):
        try:
            ebv2.delete_event_bus(EventBusArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code not in ("ResourceInUseException", "InvalidStateException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _drop_subscriber(ebv2, arn: str) -> None:
    try:
        ebv2.delete_subscriber(SubscriberArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _GONE_S
    while True:
        try:
            ebv2.describe_subscriber(SubscriberArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("subscriber still described after its delete")
        time.sleep(2)


def _role(ctx, iam, label: str, principal: dict, policy: dict) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _session(ctx, role_arn: str):
    """An eventbridgev2 client signed as the role."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-caller",
                                  DurationSeconds=900)
            break
        except ClientError as exc:
            # a new role's trust policy reaches STS a few seconds after CreateRole
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    creds = got["Credentials"]
    client = ctx.client("eventbridgev2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client


def _own_names(ebv2, bus_arn: str, prefix: str) -> set[str]:
    names, token = set(), None
    while True:
        page = ebv2.list_subscribers(EventBusArn=bus_arn, NamePrefix=prefix,
                                     **({"NextToken": token} if token else {}))
        names |= {s["Name"] for s in page.get("Subscribers", [])}
        token = page.get("NextToken")
        if not token:
            return names


def _listing_settles(read, expected, budget_s: float = 60.0):
    """Re-read a listing until it equals ``expected``: a create reaches the list a little later."""
    end = time.monotonic() + budget_s
    while True:
        got = read()
        if got == expected:
            return got
        if time.monotonic() > end:
            raise AssertionError(f"listing settled on {got!r}, expected {expected!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A create is checked against the new subscriber's ARN ending in a wildcard, so a grant naming
    the subscriber by exact name is refused while a grant on a name prefix allows the create.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-custom-bus-access-actions.html
    """
    ebv2 = ctx.client("eventbridgev2")
    iam = ctx.client("iam")
    region, account = ctx.region, ctx.account

    bus_arn = _make_bus(ctx, ebv2, "bus")
    target_arn = _make_bus(ctx, ebv2, "dest")
    partition = bus_arn.split(":")[1]

    delivery_role = _role(ctx, iam, "deliver", {"Service": "events.amazonaws.com"}, {
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "events:PutEvents", "Resource": target_arn}]})

    stem = ctx.unique_name("sim2real-xsvc-sub").lower()
    prefixed = f"{stem}-p-one"
    exact = f"{stem}-exact"
    sub_base = f"arn:{partition}:events:{region}:{account}:subscriber"
    caller_role = _role(ctx, iam, "caller", {"AWS": f"arn:{partition}:iam::{account}:root"}, {
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "events:CreateSubscriber",
             "Resource": [bus_arn, f"{sub_base}/{stem}-p*", f"{sub_base}/{exact}"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": delivery_role},
        ]})
    caller = _session(ctx, caller_role)

    invoke = {"RoleArn": delivery_role, "TargetArn": target_arn, "EventBusV2Parameters": {}}

    def create(name: str):
        return caller.create_subscriber(
            Name=name, EventBusArn=bus_arn, InvokeConfiguration=invoke,
            ClientToken=ctx.unique_name("sim2real-stok-"))

    # The grant on the name prefix allows the create once the role policy has propagated.
    ctx.on_cleanup(lambda: _drop_subscriber_named(ebv2, bus_arn, prefixed))
    for attempt in range(10):
        try:
            made = create(prefixed)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    made_arn = made["SubscriberArn"]
    assert re.fullmatch(_SUB_ARN.format(region=re.escape(region), account=account,
                                        name=re.escape(prefixed)), made_arn), (
        f"created subscriber ARN {made_arn!r} does not have the subscriber/<name>/<id> form"
    )

    # The grant naming `subscriber/<exact>` cannot match the checked `subscriber/<exact>/*`.
    ctx.on_cleanup(lambda: _drop_subscriber_named(ebv2, bus_arn, exact))
    code, message = _code_and_message(lambda: create(exact))
    assert (code, message) == ("AccessDeniedException", "Access denied."), (
        f"exact-name grant: got ({code!r}, {message!r})"
    )

    # A second name under the same prefix, created after the refusal, is allowed too.
    second = f"{stem}-p-two"
    ctx.on_cleanup(lambda: _drop_subscriber_named(ebv2, bus_arn, second))
    second_arn = create(second)["SubscriberArn"]
    assert re.fullmatch(_SUB_ARN.format(region=re.escape(region), account=account,
                                        name=re.escape(second)), second_arn), (
        f"second subscriber ARN {second_arn!r} does not have the subscriber/<name>/<id> form"
    )

    # Once both later-allowed names are listed the listing is current: the refused one is absent.
    names = _listing_settles(lambda: _own_names(ebv2, bus_arn, stem), {prefixed, second})
    assert exact not in names, "refused subscriber exists on the bus"

    described = ebv2.describe_subscriber(SubscriberArn=made_arn)
    assert described["InvokeConfiguration"]["RoleArn"] == delivery_role, (
        f"stored RoleArn {described['InvokeConfiguration'].get('RoleArn')!r} != the delivery role"
    )


def _drop_subscriber_named(ebv2, bus_arn: str, name: str) -> None:
    """Delete the subscriber called ``name`` on the bus, if one was created."""
    token = None
    while True:
        page = ebv2.list_subscribers(EventBusArn=bus_arn, NamePrefix=name,
                                     **({"NextToken": token} if token else {}))
        for sub in page.get("Subscribers", []):
            if sub["Name"] == name:
                _drop_subscriber(ebv2, sub["SubscriberArn"])
        token = page.get("NextToken")
        if not token:
            return


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
