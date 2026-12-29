"""detach-thing-principal-from-missing-thing-not-found-inside-thing-arn-grant-denied-outside."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detach-thing-principal-from-missing-thing-not-found-inside-thing-arn-grant-denied-outside"
GROUP = "thing-arn-condition"
SERVICES = ["iam", "iot", "sts"]

_TAG = {"Key": "sim2real", "Value": "iot-detach-thing-arn"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _with_backoff(ctx, fn, *retry_codes: str):
    """``fn()``, retried on ``retry_codes`` while a new grant propagates (at most 10 tries)."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            if (attempt == 9 or exc.response["Error"]["Code"] not in retry_codes
                    or (left is not None and left < 60)):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _principals_of(iot, thing: str) -> set[str]:
    pages = iot.get_paginator("list_thing_principals").paginate(thingName=thing)
    return {p for page in pages for p in page["principals"]}


def _settled(ctx, read, want):
    """Poll ``read()`` until it equals ``want``; return the last value read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30)))
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _detach_cert(iot, thing: str, cert_arn: str) -> None:
    iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    deadline = time.monotonic() + 60
    while cert_arn in _principals_of(iot, thing):
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate still attached to {thing} after detach")
        time.sleep(2)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DetachThingPrincipal naming a thing that does not exist is ResourceNotFoundException when
    the caller's iot:thingArn grant covers that name and AccessDenied when it does not.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DetachThingPrincipal.html
    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_iot.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    sts = ctx.client("sts")
    base = ctx.unique_name("sim2real-xsvc-dtp")

    thing = f"{base}-dev"
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:iot:{ctx.region}:{ctx.account}:thing/{re.escape(thing)}",
                        thing_arn), "CreateThing answered a thingArn not shaped for the new thing"
    # IoT TagResource refuses a thing ARN, so the thing's handle is its sim2real- name prefix.
    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_certificate(certificateId=cert_id),
                             "ResourceNotFoundException"))
    assert len(cert_id) == 64 and re.fullmatch(r"(0x)?[a-fA-F0-9]+", cert_id), (
        f"certificateId is not 64 hexadecimal characters (length {len(cert_id)})"
    )
    assert re.fullmatch(rf"arn:[^:]+:iot:{ctx.region}:{ctx.account}:cert/{re.escape(cert_id)}",
                        cert_arn), "certificateArn is not the cert ARN of the returned certificateId"
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(_teardown(lambda: _detach_cert(iot, thing, cert_arn),
                             "ResourceNotFoundException"))

    partition = cert_arn.split(":")[1]
    thing_arn_base = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:thing"
    caller = f"{base}-caller"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    caller_arn = iam.create_role(RoleName=caller, AssumeRolePolicyDocument=json.dumps(trust),
                                 Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(caller)}",
                        caller_arn), "CreateRole answered an ARN not shaped for the caller role"
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "iot:DetachThingPrincipal", "Resource": cert_arn,
        "Condition": {"StringLike": {"iot:thingArn": f"{thing_arn_base}/{base}-*"}}}]}
    iam.put_role_policy(RoleName=caller, PolicyName="inline", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=caller, PolicyName="inline"),
                             "NoSuchEntity"))

    creds = _with_backoff(ctx, lambda: sts.assume_role(
        RoleArn=caller_arn, RoleSessionName="detach")["Credentials"], "AccessDenied")
    scoped = ctx.client("iot", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    covered_missing = f"{base}-absent"
    uncovered_missing = f"other-{base}"

    def not_found_inside():
        # Answers AccessDeniedException, or UnrecognizedClientException for the session's token,
        # only until the new role and its grant reach IoT.
        _with_backoff(ctx, lambda: scoped.detach_thing_principal(
            thingName=covered_missing, principal=cert_arn), "AccessDeniedException",
            "UnrecognizedClientException")

    code, message = _refusal(not_found_inside)
    assert code == "ResourceNotFoundException", (
        f"detaching from a missing thing the grant covers was refused with {code!r}"
    )
    expected = (f"Failed to detach the principal {cert_arn} from thing {covered_missing} "
                "because the thing does not exist in your account")
    assert message == expected, f"not-found message was {message!r}, expected {expected!r}"

    code, message = _refusal(lambda: scoped.detach_thing_principal(
        thingName=uncovered_missing, principal=cert_arn))
    assert code == "AccessDeniedException", (
        f"detaching from a missing thing outside the grant was refused with {code!r}"
    )
    session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller}/detach"
    expected = (f"User: {session} is not authorized to perform: iot:DetachThingPrincipal on "
                f"resource: {cert_arn} because no identity-based policy allows the "
                "iot:DetachThingPrincipal action")
    assert message == expected, f"denial message was {message!r}, expected {expected!r}"

    held = _settled(ctx, lambda: _principals_of(iot, thing), {cert_arn})
    assert held == {cert_arn}, f"the refused detaches changed the thing's principals to {held!r}"

    scoped.detach_thing_principal(thingName=thing, principal=cert_arn)
    after = _settled(ctx, lambda: _principals_of(iot, thing), set())
    assert after == set(), f"the granted detach left principals {after!r} on the thing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
