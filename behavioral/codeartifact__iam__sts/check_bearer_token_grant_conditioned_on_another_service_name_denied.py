"""bearer-token-grant-conditioned-on-another-service-name-denied."""
from __future__ import annotations

import base64
import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bearer-token-grant-conditioned-on-another-service-name-denied"
GROUP = "authorization-tokens"
SERVICES = ["codeartifact", "iam", "sts"]

_POLICY = "bearer-token"
_TOKEN_SECONDS = 900
#: The other service principal that mints bearer tokens through sts:GetServiceBearerToken.
_OTHER_SERVICE = "ecr-public.amazonaws.com"
_THIS_SERVICE = "codeartifact.amazonaws.com"


def _teardown(undo, *not_found: str):
    """Cleanup for ``undo()``: only the resource's own not-found codes count as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _token(ca, domain: str):
    """GetAuthorizationToken's answer, or the (code, message) refusing it."""
    try:
        return ca.get_authorization_token(domain=domain, durationSeconds=_TOKEN_SECONDS)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _wait_for(read, settled, *, budget_s: float, about: str):
    """Repeat ``read`` until ``settled``; pauses start at 2 s and grow; raises on timeout."""
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if settled(got):
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"still waiting for {about} after {budget_s:.0f}s; got {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _policy(service_name: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "codeartifact:GetAuthorizationToken", "Resource": "*"},
        {"Effect": "Allow", "Action": "sts:GetServiceBearerToken", "Resource": "*",
         "Condition": {"StringEquals": {"sts:AWSServiceName": service_name}}},
    ]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An sts:GetServiceBearerToken grant conditioned on sts:AWSServiceName naming another service
    leaves GetAuthorizationToken refused with AccessDeniedException; conditioning the same grant
    on codeartifact.amazonaws.com makes the identical call return a token.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/security_iam_id-based-policy-examples.html
    """
    ca = ctx.client("codeartifact")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    domain = ctx.unique_name("sim2real-xsvc-tok-").lower()
    domain_arn = ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])["domain"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    partition = domain_arn.split(":")[1]
    assert domain_arn == f"arn:{partition}:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}", (
        f"CreateDomain returned ARN {domain_arn!r} for domain {domain!r}")

    role_name = ctx.unique_name("sim2real-xsvc-tokrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{ctx.account}:role/{re.escape(role_name)}",
                        role_arn), f"CreateRole returned ARN {role_arn!r} for role {role_name!r}"
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=_policy(_OTHER_SERVICE))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY), "NoSuchEntity"))

    pause = 2.0
    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="token-minter",
                                      DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:{re.escape(partition)}:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/token-minter",
        session_arn), f"AssumeRole returned session ARN {session_arn!r} for role {role_name!r}"
    c = assumed["Credentials"]
    minter = ctx.client("codeartifact", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    # Until the inline policy is live the refusal names codeartifact:GetAuthorizationToken; once it
    # is, only the bearer-token condition stands between the role and a token.
    bearer_denial = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: sts:GetServiceBearerToken on "
        f"resource: {session_arn} because no identity-based policy allows the "
        f"sts:GetServiceBearerToken action",
    )
    refused = _wait_for(lambda: _token(minter, domain),
                        lambda r: isinstance(r, dict) or "sts:GetServiceBearerToken" in r[1],
                        budget_s=budget, about="the codeartifact:GetAuthorizationToken grant")
    assert refused == bearer_denial, (
        f"with the bearer-token grant conditioned on {_OTHER_SERVICE!r}, GetAuthorizationToken "
        f"gave {refused!r}; expected {bearer_denial!r}")

    # The one change: the condition names this service.
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=_policy(_THIS_SERVICE))
    before = datetime.datetime.now(datetime.timezone.utc)
    granted = _wait_for(lambda: _token(minter, domain), lambda r: isinstance(r, dict),
                        budget_s=budget, about=f"the grant conditioned on {_THIS_SERVICE!r}")
    after = datetime.datetime.now(datetime.timezone.utc)
    token = granted["authorizationToken"]
    # The token is a JWE in compact serialization: five base64url segments, the first a JSON
    # protected header naming its key-management and content-encryption algorithms.
    parts = token.split(".") if isinstance(token, str) else []
    shape = [(len(p), bool(re.fullmatch(r"[A-Za-z0-9_-]+", p))) for p in parts]
    assert len(parts) == 5 and all(ok for _, ok in shape), (
        f"the admitted call returned a token of {len(parts)} dot-separated segments with "
        f"(length, base64url) {shape!r}, expected five non-empty base64url segments")
    header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
    assert isinstance(header, dict) and {"alg", "enc"} <= set(header), (
        f"the token's protected header decodes to keys "
        f"{sorted(header) if isinstance(header, dict) else type(header).__name__!r}, expected "
        f"at least 'alg' and 'enc'")
    low = before + datetime.timedelta(seconds=_TOKEN_SECONDS - 30)
    high = after + datetime.timedelta(seconds=_TOKEN_SECONDS + 30)
    assert low <= granted["expiration"] <= high, (
        f"the token expires at {granted['expiration'].isoformat()}, outside "
        f"[{low.isoformat()}, {high.isoformat()}] for durationSeconds={_TOKEN_SECONDS}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
