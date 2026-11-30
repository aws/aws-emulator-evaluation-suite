"""self-managed-kafka-bootstrap-server-of-300-chars-rejected-as-malformed."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "self-managed-kafka-bootstrap-server-of-300-chars-rejected-as-malformed"
GROUP = "validation"
SERVICES = ["lambda", "secretsmanager"]

#: A new mapping leaves its Creating state on its own schedule; a delete waits for that.
MAPPING_SETTLE_WAIT_S = 300
#: The modelled length bound of one bootstrap server entry.
_ENTRY_MAX = 300
#: Within the 253-character limit of a DNS name, built from the same labels.
_WELL_FORMED = 200
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_SETTLING = ("Creating", "Enabling", "Disabling", "Updating", "Deleting")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bootstrap_server(length: int) -> str:
    """A ``host:port`` of exactly ``length`` characters under the reserved ``.invalid`` TLD."""
    tail = ".invalid:9092"
    room = length - len(tail)
    labels = []
    while room > 0:
        take = min(50, room)
        if room - take == 1:
            take -= 1  # never leave a single character for a label plus its dot
        labels.append("k" * (take - 1) if labels else "k" * take)
        room -= take
    host = ".".join(labels) + tail
    assert len(host) == length, f"built a bootstrap server of {len(host)} characters"
    return host


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted, answering {out!r}")


def _settle(lam, uuid: str) -> str:
    """The mapping's first non-transitional State, or ``gone`` once it no longer exists."""
    deadline = time.monotonic() + MAPPING_SETTLE_WAIT_S
    while True:
        try:
            state = lam.get_event_source_mapping(UUID=uuid)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            state = "gone"
        if state not in _SETTLING:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping still {state!r} after {MAPPING_SETTLE_WAIT_S}s")
        time.sleep(2)


def _drop_mapping(lam, uuid: str) -> None:
    """Delete a mapping once it is settled and wait until a read reports it gone."""
    if _settle(lam, uuid) == "gone":
        return
    _teardown(lambda: lam.delete_event_source_mapping(UUID=uuid), "ResourceNotFoundException")()
    final = _settle(lam, uuid)
    if final != "gone":
        raise AssertionError(f"mapping {uuid} settled as {final!r} instead of being deleted")


def _mapping_uuids(lam, fn: str) -> list:
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn)
    return sorted(m["UUID"] for page in pages for m in page["EventSourceMappings"])


def _code_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("consumer.py", "def handle(event, context):\n    return len(event)\n")
    return buf.getvalue()


def _broker_secret(ctx, sm) -> str:
    """A username and password secret for the broker's BASIC_AUTH."""
    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-kbe-auth-"),
        SecretString=json.dumps({"username": "consumer", "password": ctx.unique_name("pw")}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    arn = secret["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    return arn


def _new_function(ctx, lam, iam, secret_arn: str) -> str:
    """A function whose own role may read the broker secret; the create waits out propagation."""
    role = ctx.unique_name("sim2real-behav-kbe-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_secret = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-broker-secret",
                        PolicyDocument=json.dumps(read_secret))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-broker-secret"),
        "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-behav-kbe-")
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="consumer.handle", Code={"ZipFile": _code_zip()},
                                MemorySize=128, Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # IAM propagation exposes no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return fn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A bootstrap server at the 300-character entry bound is refused as malformed, since no
    well-formed host:port is that long, and creates no mapping; the same labels at 200 are stored.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    secret_arn = _broker_secret(ctx, sm)
    fn = _new_function(ctx, lam, iam, secret_arn)
    topic = "sim2real-orders"

    def request(server: str) -> dict:
        # Disabled, and on a reserved TLD: the mapping never polls or resolves its broker.
        return dict(FunctionName=fn, Topics=[topic], StartingPosition="LATEST", Enabled=False,
                    SelfManagedEventSource={"Endpoints": {"KAFKA_BOOTSTRAP_SERVERS": [server]}},
                    SourceAccessConfigurations=[{"Type": "BASIC_AUTH", "URI": secret_arn}],
                    Tags={"sim2real": CHECK})

    neighbour = _bootstrap_server(_WELL_FORMED)
    made = lam.create_event_source_mapping(**request(neighbour))
    uuid = made["UUID"]
    ctx.on_cleanup(lambda: _drop_mapping(lam, uuid))
    assert isinstance(uuid, str) and _UUID.fullmatch(uuid), (
        f"the new mapping's UUID is not a lowercase 36-character UUID: {len(str(uuid))} chars")
    state = _settle(lam, uuid)
    assert state == "Disabled", f"the accepted disabled mapping settled as {state!r}"
    stored = lam.get_event_source_mapping(UUID=uuid)
    servers = stored["SelfManagedEventSource"]["Endpoints"]["KAFKA_BOOTSTRAP_SERVERS"]
    assert servers == [neighbour], (
        f"the mapping stores servers of {[len(s) for s in servers]!r} characters, "
        f"not the {_WELL_FORMED} sent")

    at_bound = _bootstrap_server(_ENTRY_MAX)
    got = _refusal(lambda: lam.create_event_source_mapping(**request(at_bound)))
    assert got == ("InvalidParameterValueException",
                   "Malformed self managed event source endpoints provided"), (
        f"a {_ENTRY_MAX}-character bootstrap server answered {got!r}")
    listed = _mapping_uuids(lam, fn)
    assert listed == [uuid], (
        f"after the refusal the function lists {len(listed)} mappings, expected only the first")
    again = lam.get_event_source_mapping(UUID=uuid)
    assert again["SelfManagedEventSource"] == stored["SelfManagedEventSource"], (
        "the refused request changed the existing mapping's bootstrap servers")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
