"""associate-iam-principal-before-role-exists-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-iam-principal-before-role-exists-rejected"
GROUP = "access"
SERVICES = ["iam", "servicecatalog"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _principals(sc, portfolio_id: str) -> set:
    found = set()
    for page in sc.get_paginator("list_principals_for_portfolio").paginate(PortfolioId=portfolio_id):
        found |= {(p["PrincipalARN"], p["PrincipalType"]) for p in page["Principals"]}
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With PrincipalType IAM a role ARN of this account is accepted only once the role exists:
    before CreateRole it is refused and absent; after it the same call lists the role's id.

    Reference: https://docs.aws.amazon.com/servicecatalog/latest/APIReference/API_AssociatePrincipalWithPortfolio.html
    """
    iam = ctx.client("iam")
    sc = ctx.client("servicecatalog")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    assert re.fullmatch(rf"arn:[a-z-]+:(iam|sts)::{ctx.account}:.+", caller_arn), (
        f"GetCallerIdentity returned an Arn of {len(caller_arn)} chars, not an ARN of this account"
    )
    partition = caller_arn.split(":")[1]

    portfolio_id = sc.create_portfolio(
        DisplayName=ctx.unique_name("sim2real-xsvc-pf-"), ProviderName="sim2real",
        IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["PortfolioDetail"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sc.delete_portfolio(Id=portfolio_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"port-[a-z0-9]{13}", portfolio_id), (
        f"CreatePortfolio returned an id of {len(portfolio_id)} chars, not port- and 13 more"
    )

    role_name = ctx.unique_name("sim2real-xsvc-sc-end-")[:64]
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"

    # Registered before the refused call, so an unexpected acceptance is undone too.
    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_principal_from_portfolio(PortfolioId=portfolio_id,
                                                         PrincipalARN=role_arn),
        "ResourceNotFoundException"))
    code, message = _refusal(lambda: sc.associate_principal_with_portfolio(
        PortfolioId=portfolio_id, PrincipalARN=role_arn, PrincipalType="IAM"))
    assert (code, message) == (
        "ResourceNotFoundException", f"The Principal with ARN {role_arn} could not be found"), (
        f"associating the not-yet-created role answered {code!r}: {message!r}"
    )
    before = _principals(sc, portfolio_id)
    assert before == set(), (
        f"the new portfolio lists {len(before)} principal(s) after the refused association"
    )

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_id = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["RoleId"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(r"AROA[A-Z0-9]{17,}", role_id), (
        f"CreateRole returned a RoleId of {len(role_id)} chars, not AROA and 17 or more"
    )
    # Disassociated while the role still exists: the ARN no longer resolves once it is deleted.
    ctx.on_cleanup(_teardown(
        lambda: sc.disassociate_principal_from_portfolio(PortfolioId=portfolio_id,
                                                         PrincipalARN=role_arn),
        "ResourceNotFoundException"))

    # A new role reaches Service Catalog after a short IAM propagation window.
    delay = 1.0
    for attempt in range(10):
        try:
            sc.associate_principal_with_portfolio(
                PortfolioId=portfolio_id, PrincipalARN=role_arn, PrincipalType="IAM")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)

    # The association resolves the ARN to the role it names and lists the role's unique id.
    after = _principals(sc, portfolio_id)
    assert after == {(role_id, "IAM")}, (
        f"the portfolio lists {len(after)} principal(s) {sorted(t for _, t in after)!r}; "
        f"expected only the new role's unique id, IAM"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
