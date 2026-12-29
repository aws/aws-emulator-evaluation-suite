"""import-key-denied-to-a-role-without-the-permission-audited-under-the-role-session."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-key-denied-to-a-role-without-the-permission-audited-under-the-role-session"
GROUP = "audit"
SERVICES = ["cloudtrail", "payment-cryptography"]

# Event history typically lists a management event within minutes and promises fifteen.
_AUDIT_WAIT_S = 1080.0
_SOURCE = "payment-cryptography.amazonaws.com"
_POLICY = "alias-calls"
_GRANT = "import-key"


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _import_refused(ctx, pc, material: dict) -> ClientError:
    """The refusal of ImportKey; a key it unexpectedly makes is scheduled for deletion, then fails."""
    try:
        made = pc.import_key(KeyMaterial=material)
    except ClientError as exc:
        return exc
    arn = made["Key"]["KeyArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: pc.delete_key(KeyIdentifier=a, DeleteKeyInDays=3),
                             "ResourceNotFoundException"))
    raise AssertionError(f"ImportKey was accepted and made a key in state {made['Key']['KeyState']!r}")


def _until_authorized(fn, denied_code: str):
    """Call ``fn``, retrying while a just-written IAM change still answers ``denied_code``."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != denied_code or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _session(ctx, sts, role_arn: str, name: str):
    """A payment-cryptography client signed as a session of the role."""
    creds = _until_authorized(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"],
        "AccessDenied",
    )
    return ctx.client("payment-cryptography", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _listed(ct, request_id: str, start: datetime.datetime) -> dict | None:
    """The ImportKey event-history record of ``request_id``, if listed yet."""
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": "ImportKey"}],
        StartTime=start,
    )
    for page in pages:
        for event in page["Events"]:
            body = json.loads(event["CloudTrailEvent"])
            if body.get("requestID") == request_id:
                return body
    return None


def _await_records(ctx, ct, ids: list[str], start: datetime.datetime) -> list[dict]:
    """Poll until each ImportKey request in ``ids`` has its record, in that order."""
    left = ctx.time_left()
    budget = _AUDIT_WAIT_S if left is None else max(5.0, min(_AUDIT_WAIT_S, left - 90.0))
    deadline = time.monotonic() + budget
    found: dict[str, dict] = {}
    pause = 2.0
    while True:
        for rid in ids:
            if rid not in found:
                body = _listed(ct, rid, start)
                if body is not None:
                    found[rid] = body
        if len(found) == len(ids):
            return [found[rid] for rid in ids]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history listed {len(found)} of {len(ids)} ImportKey requests in {budget:.0f} s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A role lacking payment-cryptography:ImportKey is refused AccessDeniedException, audited under
    its session; once granted, the same request passes authorization to ResourceNotFoundException.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ct = ctx.client("cloudtrail")
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    role_name = ctx.unique_name("sim2real-xsvc-pcimport-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    alias_arns = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:alias/sim2real-*"
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["payment-cryptography:CreateAlias",
                                          "payment-cryptography:DeleteAlias"],
            "Resource": alias_arns}]}))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName=_POLICY), "NoSuchEntity"))

    session = ctx.unique_name("sim2real-imp-")
    pc = _session(ctx, sts, role["Arn"], session)
    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session}"

    # Positive control: the role's own permission works, so the refusal below is the policy's.
    alias = ctx.unique_name("alias/sim2real-xsvc-role-")
    made = _until_authorized(lambda: pc.create_alias(AliasName=alias), "AccessDeniedException")
    ctx.on_cleanup(_teardown(lambda a=alias: ctx.client("payment-cryptography").delete_alias(
        AliasName=a), "ResourceNotFoundException"))
    assert made["Alias"] == {"AliasName": alias}, f"CreateAlias as the role returned {made['Alias']!r}"

    key_id = ctx.unique_name("sim2realnowrap").replace("-", "")
    absent_arn = f"arn:aws:payment-cryptography:{ctx.region}:{ctx.account}:key/{key_id}"
    material = {"Tr31KeyBlock": {"WrappingKeyIdentifier": absent_arn,
                                 "WrappedKeyBlock": "D0144D0AB00E0000" + "13579BDF02468ACE" * 8}}
    denied = _import_refused(ctx, pc, material)
    got = (denied.response["Error"]["Code"], denied.response["Error"].get("Message"))
    want = ("AccessDeniedException",
            f"User: {session_arn} is not authorized to perform: payment-cryptography:ImportKey "
            f"on resource: key/{key_id} because no identity-based policy allows the "
            "payment-cryptography:ImportKey action")
    assert got == want, f"ImportKey without the permission answered {got!r}, expected {want!r}"

    # Grant only ImportKey; the identical request is now authorized and meets the missing key.
    iam.put_role_policy(RoleName=role_name, PolicyName=_GRANT, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "payment-cryptography:ImportKey", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName=_GRANT), "NoSuchEntity"))
    pause = 2.0
    for attempt in range(10):  # the new statement is refused until it propagates
        allowed = _import_refused(ctx, pc, material)
        if allowed.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    got = (allowed.response["Error"]["Code"], allowed.response["Error"].get("Message"))
    assert got == ("ResourceNotFoundException", ""), (
        f"the granted ImportKey answered {got!r}, expected the missing wrapping key"
    )

    ids = [denied.response["ResponseMetadata"]["RequestId"],
           allowed.response["ResponseMetadata"]["RequestId"]]
    records = _await_records(ctx, ct, ids, start)
    seen = [(r.get("eventSource"), r.get("errorCode"), r.get("userIdentity", {}).get("type"),
             r.get("userIdentity", {}).get("arn")) for r in records]
    assert seen == [
        (_SOURCE, "AccessDenied", "AssumedRole", session_arn),
        (_SOURCE, "ResourceNotFoundException", "AssumedRole", session_arn),
    ], f"the two ImportKey records read {seen!r}"
    issuer = records[0].get("userIdentity", {}).get("sessionContext", {}).get("sessionIssuer", {})
    assert issuer.get("arn") == role["Arn"], "the denied record's session issuer is not the role"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
