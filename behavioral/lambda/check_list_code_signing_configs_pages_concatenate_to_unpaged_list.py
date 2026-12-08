"""list-code-signing-configs-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-signing-configs-pages-concatenate-to-unpaged-list"
GROUP = "code-signing"
SERVICES = ["lambda"]

#: How many configurations the check creates, so that MaxItems=1 needs several pages.
OWN_CONFIGS = 3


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


def _walk(lam, page_size=None) -> tuple[list[str], list[int]]:
    """Every listed CodeSigningConfigArn following NextMarker, and the size of each page."""
    arns, sizes, marker = [], [], None
    while True:
        kwargs = {}
        if page_size is not None:
            kwargs["MaxItems"] = page_size
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_code_signing_configs(**kwargs)
        items = page["CodeSigningConfigs"]
        sizes.append(len(items))
        arns += [c["CodeSigningConfigArn"] for c in items]
        marker = page.get("NextMarker")
        if not marker:
            return arns, sizes


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCodeSigningConfigs paged one item at a time returns pages of at most one item whose
    concatenation holds each of the caller's configurations exactly once, as the unpaged list does.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ListCodeSigningConfigs.html
    """
    lam = ctx.client("lambda")
    signer = ctx.client("signer")

    profile = ctx.unique_name("sim2real-pager-").replace("-", "")[:64]
    made = signer.put_signing_profile(profileName=profile, platformId="AWSLambda-SHA384-ECDSA",
                                      tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: signer.cancel_signing_profile(profileName=profile),
                             "ResourceNotFoundException"))

    own = []
    for index in range(OWN_CONFIGS):
        config = lam.create_code_signing_config(
            Description=f"sim2real paging member {index}",
            AllowedPublishers={"SigningProfileVersionArns": [made["profileVersionArn"]]},
            Tags={"sim2real": CHECK})["CodeSigningConfig"]
        arn = config["CodeSigningConfigArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: lam.delete_code_signing_config(CodeSigningConfigArn=a),
            "ResourceNotFoundException"))
        own.append(arn)

    whole, _ = _walk(lam)
    for arn in own:
        assert whole.count(arn) == 1, (
            f"the unpaged list holds one of the new configurations {whole.count(arn)} times")

    paged, sizes = _walk(lam, page_size=1)
    assert max(sizes) <= 1, f"MaxItems=1 returned a page of {max(sizes)} configurations"
    assert len(sizes) >= OWN_CONFIGS, (
        f"{OWN_CONFIGS} configurations came back in only {len(sizes)} pages of one")
    for arn in own:
        assert paged.count(arn) == 1, (
            f"the paged listing holds one of the new configurations {paged.count(arn)} times")
    mine_whole = [a for a in whole if a in own]
    mine_paged = [a for a in paged if a in own]
    assert sorted(mine_paged) == sorted(mine_whole), (
        f"paged and unpaged listings disagree on the new configurations: "
        f"{len(mine_paged)} paged, {len(mine_whole)} unpaged")
    assert len(set(paged)) == len(paged), (
        f"the paged listing repeats {len(paged) - len(set(paged))} configuration(s)")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
