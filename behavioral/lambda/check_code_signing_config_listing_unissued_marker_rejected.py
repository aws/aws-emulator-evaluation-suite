"""code-signing-config-listing-unissued-marker-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-signing-config-listing-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["lambda"]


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


def _listed(lam) -> set[str]:
    """Every configuration ARN the listing returns at its default page size, all pages followed."""
    arns: set[str] = set()
    for page in lam.get_paginator("list_code_signing_configs").paginate():
        arns.update(c["CodeSigningConfigArn"] for c in page["CodeSigningConfigs"])
    return arns


def _refusal(fn) -> tuple[str, str, int]:
    """``(code, message, status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (err["Code"], err.get("Message", ""),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the listing to be refused, but it answered: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A marker the listing issued is accepted as the next page's Marker, while a marker it never
    issued is refused as an invalid parameter naming the value, instead of restarting the listing.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ListCodeSigningConfigs.html
    """
    lam = ctx.client("lambda")
    signer = ctx.client("signer")

    profile = "sim2real_behav_cscmark_" + uuid.uuid4().hex[:12]
    version_arn = signer.put_signing_profile(
        profileName=profile, platformId="AWSLambda-SHA384-ECDSA",
        tags={"sim2real": CHECK},
    )["profileVersionArn"]
    ctx.on_cleanup(_teardown(lambda: signer.cancel_signing_profile(profileName=profile),
                             "ResourceNotFoundException"))
    assert version_arn.startswith(f"arn:aws:signer:{ctx.region}:{ctx.account}:/signing-profiles/"
                                  f"{profile}/"), f"profile version ARN has shape {version_arn!r}"

    label = ctx.unique_name("sim2real-behav-cscmark-")
    own: set[str] = set()
    for n in range(2):
        cfg = lam.create_code_signing_config(
            Description=f"{label}-{n}",
            AllowedPublishers={"SigningProfileVersionArns": [version_arn]},
            Tags={"sim2real": CHECK},
        )["CodeSigningConfig"]
        arn = cfg["CodeSigningConfigArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: lam.delete_code_signing_config(CodeSigningConfigArn=a),
            "ResourceNotFoundException"))
        assert arn == (f"arn:aws:lambda:{ctx.region}:{ctx.account}:code-signing-config:"
                       f"{cfg['CodeSigningConfigId']}"), f"created config ARN is {arn!r}"
        own.add(arn)

    # A listing read right after the creates may lag them; wait until both are listed.
    deadline = time.monotonic() + max(30.0, min(90.0, ctx.time_left() - 60.0))
    while not own <= _listed(lam) and time.monotonic() < deadline:
        time.sleep(2)

    first = lam.list_code_signing_configs(MaxItems=1)
    issued = first.get("NextMarker")
    assert issued, f"a one-item page over at least two configurations issued no marker: {first!r}"
    followed = lam.list_code_signing_configs(MaxItems=1, Marker=issued)
    assert len(followed["CodeSigningConfigs"]) == 1, (
        f"the issued marker led to a page of {len(followed['CodeSigningConfigs'])} items"
    )
    assert (followed["CodeSigningConfigs"][0]["CodeSigningConfigArn"]
            != first["CodeSigningConfigs"][0]["CodeSigningConfigArn"]), (
        "the issued marker returned the first page's item again"
    )

    unissued = "sim2real-marker-" + uuid.uuid4().hex
    code, message, status = _refusal(
        lambda: lam.list_code_signing_configs(MaxItems=1, Marker=unissued))
    # The message is a fixed template naming the refused marker, which this run made up.
    template = message.replace(unissued, "<marker>")
    assert (code, template) == ("InvalidParameterValueException", "Invalid marker value: <marker>"), (
        f"an unissued marker was refused with {code!r} and message template {template!r}"
    )
    assert status == 400, f"refusal status was {status!r}"

    again = lam.list_code_signing_configs(MaxItems=1, Marker=issued)
    assert len(again["CodeSigningConfigs"]) == 1, (
        f"after the refusal the issued marker led to {again['CodeSigningConfigs']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
