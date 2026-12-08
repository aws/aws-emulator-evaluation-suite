"""code-signing-config-get-returns-each-member-the-create-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-signing-config-get-returns-each-member-the-create-set"
GROUP = "code-signing"
SERVICES = ["lambda", "signer"]

_POLICIES = {"UntrustedArtifactOnDeployment": "Enforce"}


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


def _profile_version(ctx, signer, label: str) -> str:
    """The version ARN of a Lambda signing profile of the check's own, cancelled at cleanup."""
    # Signer profile names allow letters, digits and underscores only.
    name = ctx.unique_name(f"sim2real_csc_{label}_").replace("-", "_")
    out = signer.put_signing_profile(profileName=name, platformId="AWSLambda-SHA384-ECDSA",
                                     tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: signer.cancel_signing_profile(profileName=name),
                             "ResourceNotFoundException"))
    return out["profileVersionArn"]


def _listed(lam, arn: str) -> list:
    """Every ListCodeSigningConfigs item whose ARN is ``arn``, across all pages."""
    found = []
    for page in lam.get_paginator("list_code_signing_configs").paginate():
        found.extend(c for c in page["CodeSigningConfigs"] if c["CodeSigningConfigArn"] == arn)
    return found


def _settled(read, want, budget_s: float = 60.0):
    """``read()`` once it equals ``want``, or its last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetCodeSigningConfig returns the description, both allowed publisher versions, the Enforce
    policy and the tags CreateCodeSigningConfig was given, and the list item matches the get.
    """
    lam = ctx.client("lambda")
    signer = ctx.client("signer")
    publishers = sorted([_profile_version(ctx, signer, "a"), _profile_version(ctx, signer, "b")])
    description = f"release gate for {ctx.unique_name('orders-')}"
    labels = {"sim2real": CHECK, "stage": "release"}

    made = lam.create_code_signing_config(
        Description=description,
        AllowedPublishers={"SigningProfileVersionArns": publishers},
        CodeSigningPolicies=_POLICIES, Tags=labels)["CodeSigningConfig"]
    arn = made["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_code_signing_config(CodeSigningConfigArn=arn),
                             "ResourceNotFoundException"))

    assert made["Description"] == description, (
        f"the create answered Description {made.get('Description')!r}, expected {description!r}"
    )
    echoed = made["AllowedPublishers"]["SigningProfileVersionArns"]
    assert sorted(echoed) == publishers, (
        f"the create answered {len(echoed)} allowed publisher version(s); expected the 2 it was given"
    )

    got = lam.get_code_signing_config(CodeSigningConfigArn=arn)["CodeSigningConfig"]
    assert got["CodeSigningConfigArn"] == arn, (
        "GetCodeSigningConfig answered a CodeSigningConfigArn other than the one the create returned"
    )
    assert got["Description"] == description, (
        f"Description read back as {got.get('Description')!r}, expected {description!r}"
    )
    allowed = got["AllowedPublishers"]["SigningProfileVersionArns"]
    assert sorted(allowed) == publishers, (
        f"{len(allowed)} allowed publisher version(s) read back; they must be the 2 the create set"
    )
    assert got["CodeSigningPolicies"] == _POLICIES, (
        f"CodeSigningPolicies read back as {got['CodeSigningPolicies']!r}, expected {_POLICIES!r}"
    )
    assert (got["CodeSigningConfigId"], got["LastModified"]) == (
        made["CodeSigningConfigId"], made["LastModified"]), (
        f"id and LastModified differ between create {made['LastModified']!r} "
        f"and get {got['LastModified']!r}"
    )
    assert arn.endswith(f":code-signing-config:{got['CodeSigningConfigId']}"), (
        "the configuration ARN must end with its CodeSigningConfigId"
    )

    held = _settled(lambda: lam.list_tags(Resource=arn)["Tags"], labels)
    assert held == labels, f"ListTags returned {held!r}, expected {labels!r}"

    items = _settled(lambda: _listed(lam, arn), [got])
    assert len(items) == 1, f"the configuration is listed {len(items)} time(s), expected once"
    assert items[0] == got, f"the list item {items[0]!r} differs from the get {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
