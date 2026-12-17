"""domain-policy-grant-of-put-domain-permissions-policy-is-ignored-until-the-identity-policy-grants-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-policy-grant-of-put-domain-permissions-policy-is-ignored-until-the-identity-policy-grants-it"
GROUP = "resource-policies"
SERVICES = ["codeartifact", "iam"]

_SESSION = "domain-writer"
_INLINE = "domain-writer-identity"
_WAIT_S = 180.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(call):
    """What ``call`` returned, or the ``(code, message)`` it was refused with."""
    try:
        return call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _wait_for(read, ok, *, what: str):
    """Poll ``read`` until ``ok`` holds on its value; raise naming ``what`` after the bound."""
    deadline = time.monotonic() + _WAIT_S
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {_WAIT_S:.0f}s; last answer {seen!r}")
        time.sleep(2.0)


def _bounded(call, retry_code: str):
    """Run ``call``, retrying ``retry_code`` with backoff at most ten times (a new role propagating)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _identity(statements: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _resource_policy(principal: str, actions: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "RoleGrant", "Effect": "Allow", "Principal": {"AWS": principal},
         "Action": actions, "Resource": "*"}]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A domain policy granting a role PutDomainPermissionsPolicy is not evaluated for that call
    (AccessDeniedException, policy unchanged) while its DescribeDomain grant works; granting the
    action in the role's identity policy makes the identical call replace the domain policy.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/repo-policies.html
    """
    ca = ctx.client("codeartifact")
    iam = ctx.client("iam")
    domain = ctx.unique_name("ca-dp-").lower()

    domain_arn = ca.create_domain(domain=domain, tags=[{"key": "purpose", "value": "domain-policy-put"}])[
        "domain"]["arn"]
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    parsed = re.fullmatch(
        rf"arn:(aws[a-z-]*):codeartifact:{re.escape(ctx.region)}:{ctx.account}:domain/{domain}", domain_arn)
    assert parsed, f"CreateDomain returned ARN {domain_arn!r}"
    partition = parsed.group(1)

    role = ctx.unique_name("ca-dp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "purpose", "Value": "domain-policy-put"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"CreateRole returned {role_arn!r}"
    iam.put_role_policy(RoleName=role, PolicyName=_INLINE, PolicyDocument=_identity(
        [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_INLINE),
                             "NoSuchEntity"))

    owner_doc = _resource_policy(role_arn, ["codeartifact:DescribeDomain",
                                            "codeartifact:PutDomainPermissionsPolicy"])
    owner_rev = _bounded(lambda: ca.put_domain_permissions_policy(
        domain=domain, policyDocument=owner_doc), "ValidationException")["policy"]["revision"]
    assert isinstance(owner_rev, str) and owner_rev, f"the owner's put returned revision {owner_rev!r}"

    sts = ctx.client("sts")
    issued = _bounded(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION),
                      "AccessDenied")["Credentials"]
    writer = ctx.client("codeartifact", creds={
        "aws_access_key_id": issued["AccessKeyId"],
        "aws_secret_access_key": issued["SecretAccessKey"],
        "aws_session_token": issued["SessionToken"]})
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    # The same domain policy demonstrably applies to this role for DescribeDomain.
    seen = _wait_for(lambda: _answer(lambda: writer.describe_domain(domain=domain)),
                     lambda r: isinstance(r, dict), what="the domain policy's DescribeDomain grant")
    assert seen["domain"]["arn"] == domain_arn, f"the role described {seen['domain'].get('arn')!r}"

    writer_doc = _resource_policy(role_arn, ["codeartifact:DescribeDomain",
                                             "codeartifact:ListRepositoriesInDomain"])
    attempt = lambda: _answer(lambda: writer.put_domain_permissions_policy(  # noqa: E731
        domain=domain, policyDocument=writer_doc))
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: codeartifact:PutDomainPermissionsPolicy "
        f"on resource: {domain_arn} because no identity-based policy allows the "
        f"codeartifact:PutDomainPermissionsPolicy action",
    )
    for _ in range(3):
        got = attempt()
        assert got == expected, (
            f"with the grant only in the domain policy, the role's put answered {got!r}; "
            f"expected {expected!r}")
        time.sleep(2.0)

    unchanged = ca.get_domain_permissions_policy(domain=domain)["policy"]
    assert (json.loads(unchanged["document"]), unchanged["revision"]) == (json.loads(owner_doc), owner_rev), (
        f"after the refused put the domain policy reads {unchanged!r}; expected the owner's document")

    iam.put_role_policy(RoleName=role, PolicyName=_INLINE, PolicyDocument=_identity([
        {"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"},
        {"Effect": "Allow", "Action": "codeartifact:PutDomainPermissionsPolicy", "Resource": domain_arn}]))

    granted = _wait_for(attempt, lambda r: isinstance(r, dict),
                        what="the identity policy's PutDomainPermissionsPolicy grant to take effect")
    assert granted["policy"]["resourceArn"] == domain_arn and granted["policy"]["revision"] != owner_rev, (
        f"the granted put returned {granted['policy']!r}; expected {domain_arn!r} at a new revision")

    final = ca.get_domain_permissions_policy(domain=domain)["policy"]
    assert (json.loads(final["document"]), final["revision"]) == (
        json.loads(writer_doc), granted["policy"]["revision"]), (
        f"the owner now reads the domain policy as {final!r}; expected the role's document")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
