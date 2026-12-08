"""code-signing-config-read-returns-each-created-member."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-signing-config-read-returns-each-created-member"
GROUP = "code-signing"
SERVICES = ["lambda"]

_DESCRIPTION = "trusted publishers for the payments release train"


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


def _profile_version(ctx, signer) -> str:
    """The version ARN of a fresh Lambda signing profile, cancelled at the end of the check."""
    name = ctx.unique_name("sim2real_csc_").replace("-", "_")
    signer.put_signing_profile(profileName=name, platformId="AWSLambda-SHA384-ECDSA",
                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: signer.cancel_signing_profile(profileName=name),
                             "ResourceNotFoundException"))
    got = signer.get_signing_profile(profileName=name)
    version, version_arn = got["profileVersion"], got["profileVersionArn"]
    assert re.fullmatch(r"[A-Za-z0-9]{10}", version), (
        f"profileVersion is {len(version)} chars, expected 10 letters and digits")
    shape = (rf"arn:aws(-[a-z]+)*:signer:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
             rf":/signing-profiles/{re.escape(name)}/{re.escape(version)}")
    assert re.fullmatch(shape, version_arn), (
        "profileVersionArn is not arn:<partition>:signer:<region>:<account>:"
        "/signing-profiles/<name>/<profileVersion> for this profile")
    return version_arn


def _listed(lam, arn: str) -> list:
    """Every ListCodeSigningConfigs item carrying ``arn``, across all pages."""
    found = []
    for page in lam.get_paginator("list_code_signing_configs").paginate():
        found.extend(c for c in page["CodeSigningConfigs"] if c["CodeSigningConfigArn"] == arn)
    return found


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetCodeSigningConfig and the listing return the description, every trusted publisher and the
    Enforce policy the create set, and a create that omits the policy reads back as Warn.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-codesigning.html
    """
    lam = ctx.client("lambda")
    signer = ctx.client("signer")
    publishers = [_profile_version(ctx, signer), _profile_version(ctx, signer)]
    assert publishers[0] != publishers[1], "the two signing profiles share one version ARN"

    made = lam.create_code_signing_config(
        Description=_DESCRIPTION,
        AllowedPublishers={"SigningProfileVersionArns": publishers},
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": "Enforce"},
        Tags={"sim2real": CHECK, "team": "payments"},
    )["CodeSigningConfig"]
    arn = made["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_code_signing_config(CodeSigningConfigArn=arn),
                             "ResourceNotFoundException"))

    read = lam.get_code_signing_config(CodeSigningConfigArn=arn)["CodeSigningConfig"]
    assert read["Description"] == _DESCRIPTION, f"Description read back as {read['Description']!r}"
    got = read["AllowedPublishers"]["SigningProfileVersionArns"]
    assert sorted(got) == sorted(publishers) and len(got) == 2, (
        f"read back {len(got)} publisher ARN(s), {sum(p in got for p in publishers)} of the 2 set")
    assert read["CodeSigningPolicies"] == {"UntrustedArtifactOnDeployment": "Enforce"}, (
        f"CodeSigningPolicies read back as {read['CodeSigningPolicies']!r}")
    for member in ("CodeSigningConfigArn", "CodeSigningConfigId", "LastModified"):
        assert read[member] == made[member], f"{member} differs between the create and the read"
    assert arn.endswith(f":code-signing-config:{read['CodeSigningConfigId']}"), (
        "the ARN does not end in the configuration's own id")
    assert arn.split(":")[3:5] == [ctx.region, ctx.account], (
        "the ARN does not name this Region and account")

    listed = _listed(lam, arn)
    assert listed == [read], (
        f"the listing holds {len(listed)} item(s) for the ARN; "
        f"keys {[sorted(i) for i in listed]!r} against the read's {sorted(read)!r}")

    held = lam.list_tags(Resource=arn)["Tags"]
    assert held == {"sim2real": CHECK, "team": "payments"}, f"tags read back as {held!r}"

    plain = lam.create_code_signing_config(
        AllowedPublishers={"SigningProfileVersionArns": publishers[:1]},
        Tags={"sim2real": CHECK},
    )["CodeSigningConfig"]
    plain_arn = plain["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_code_signing_config(CodeSigningConfigArn=plain_arn),
        "ResourceNotFoundException"))
    plain_read = lam.get_code_signing_config(CodeSigningConfigArn=plain_arn)["CodeSigningConfig"]
    assert plain_read["CodeSigningPolicies"] == {"UntrustedArtifactOnDeployment": "Warn"}, (
        f"an omitted policy read back as {plain_read['CodeSigningPolicies']!r}, "
        "not the Warn default")
    assert plain_read["AllowedPublishers"]["SigningProfileVersionArns"] == publishers[:1], (
        "the single-publisher configuration did not read back its one publisher")
    assert plain_arn != arn, "the second configuration reused the first one's ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
