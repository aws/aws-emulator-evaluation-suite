"""list-code-signing-configs-item-agrees-with-get-after-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-signing-configs-item-agrees-with-get-after-update"
GROUP = "code-signing"
SERVICES = ["lambda"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signing_profile(ctx) -> str:
    """A Lambda signing profile of this check's own; its version ARN is the allowed publisher."""
    signer = ctx.client("signer")
    name = ctx.unique_name("sim2realcsc").replace("-", "")[:64]
    made = signer.put_signing_profile(
        profileName=name, platformId="AWSLambda-SHA384-ECDSA", tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: signer.cancel_signing_profile(profileName=name))
    return made["profileVersionArn"]


def _new_config(ctx, lam, profile_arn: str, description: str, mode: str) -> str:
    made = lam.create_code_signing_config(
        Description=description,
        AllowedPublishers={"SigningProfileVersionArns": [profile_arn]},
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": mode},
        Tags={"sim2real": CHECK},
    )["CodeSigningConfig"]
    arn = made["CodeSigningConfigArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_code_signing_config(CodeSigningConfigArn=arn),
                             "ResourceNotFoundException"))
    return arn


def _walk(lam, **params) -> list:
    """Every page of ListCodeSigningConfigs, following NextMarker, as a list of item lists."""
    pages, marker = [], None
    for _ in range(80):
        kw = dict(params)
        if marker:
            kw["Marker"] = marker
        page = lam.list_code_signing_configs(**kw)
        pages.append(page["CodeSigningConfigs"])
        marker = page.get("NextMarker")
        if not marker:
            return pages
    raise AssertionError("ListCodeSigningConfigs did not end within 80 pages")


def _wait_for(ctx, probe, what: str, cap_s: float = 120.0):
    """Poll ``probe`` until it returns something truthy; raise naming ``what`` at the deadline."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + limit
    last = None
    while time.monotonic() < end:
        last = probe()
        if last:
            return last
        time.sleep(2)
    raise AssertionError(f"timed out waiting for {what}; last observation {last!r}")


_FIELDS = ("AllowedPublishers", "CodeSigningConfigArn", "CodeSigningConfigId",
           "CodeSigningPolicies", "Description", "LastModified")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an update, the ListCodeSigningConfigs entry for a configuration and its
    GetCodeSigningConfig output agree on every member, the new description and policy included.
    """
    lam = ctx.client("lambda")
    profile = _signing_profile(ctx)
    marker = ctx.unique_name("sim2real-cscrel-")
    arn = _new_config(ctx, lam, profile, f"{marker} before", "Warn")
    lam.update_code_signing_config(
        CodeSigningConfigArn=arn, Description=f"{marker} after",
        CodeSigningPolicies={"UntrustedArtifactOnDeployment": "Enforce"},
    )
    got = lam.get_code_signing_config(CodeSigningConfigArn=arn)["CodeSigningConfig"]
    assert got["Description"] == f"{marker} after", f"Get read description {got['Description']!r}"
    assert got["CodeSigningPolicies"] == {"UntrustedArtifactOnDeployment": "Enforce"}, (
        f"Get read policies {got['CodeSigningPolicies']!r}"
    )
    assert got["AllowedPublishers"] == {"SigningProfileVersionArns": [profile]}, (
        f"Get read {len(got['AllowedPublishers'].get('SigningProfileVersionArns', []))} publishers"
    )
    assert got["CodeSigningConfigArn"] == arn, "Get named another configuration"
    assert arn.endswith(":code-signing-config:" + got["CodeSigningConfigId"]), (
        "the configuration id is not the ARN's last segment"
    )

    def listed():
        hits = [c for p in _walk(lam) for c in p if c["CodeSigningConfigArn"] == arn]
        agree = hits and all(hits[0].get(f) == got.get(f) for f in _FIELDS)
        return hits if agree else None

    hits = _wait_for(ctx, listed, "the listed configuration to agree with Get on every member")
    assert len(hits) == 1, f"the configuration was listed {len(hits)} times"
    item = hits[0]
    differing = [f for f in _FIELDS if item.get(f) != got.get(f)]
    assert differing == [], (
        f"list and get disagree on {differing!r}: "
        f"{ {f: (item.get(f), got.get(f)) for f in differing if f != 'CodeSigningConfigArn'}!r}"
    )
    assert set(_FIELDS) <= set(item), f"the list item lacks {sorted(set(_FIELDS) - set(item))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
