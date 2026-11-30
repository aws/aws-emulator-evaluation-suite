"""publish-ccda-mapping-under-csv-format-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-ccda-mapping-under-csv-format-rejected"
GROUP = "versioning"
SERVICES = ["healthlake"]

_PROFILE_ID = re.compile(r"[a-f0-9]{32}")
_TEMPLATES = {
    "Resources/Patient.vm": '{"resourceType": "Patient", "active": true}',
    "Resources/Observation.vm": '{"resourceType": "Observation", "status": "final"}',
}


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of what ``fn`` is refused with; success is itself a failure."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the publish was expected to be refused but returned {value!r}")


def _versions(healthlake, profile_id: str) -> list[int]:
    found, token = [], None
    while True:
        kwargs = {"ProfileId": profile_id}
        if token:
            kwargs["NextToken"] = token
        page = healthlake.list_data_transformation_profile_versions(**kwargs)
        found.extend(item["Version"] for item in page["Items"])
        token = page.get("NextToken")
        if not token:
            return sorted(found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Publishing a profile whose draft holds C-CDA templates under SourceFormat CSV is refused with
    ValidationException and creates no version; the same draft publishes as version 1 under CCDA.
    """
    healthlake = ctx.client("healthlake")
    created = healthlake.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-pubfmt-"),
        Source={"ProfileMapping": {"ProfileMapping": dict(_TEMPLATES)}},
        Tags={"sim2real": CHECK},
    )
    profile_id = created["ProfileId"]

    def _remove() -> None:
        try:
            healthlake.delete_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove)
    assert _PROFILE_ID.fullmatch(profile_id), (
        f"CreateDataTransformationProfile returned a ProfileId of length {len(profile_id)} that is not 32 lowercase hex"
    )
    assert created["Version"] == 0, f"a new profile started at version {created['Version']!r}, not the draft 0"

    got = _rejection(lambda: healthlake.publish_data_transformation_profile(ProfileId=profile_id, SourceFormat="CSV"))
    want = ("ValidationException", "CSV profile mapping must contain exactly one key: 'mapping-config.yaml'")
    assert got == want, f"publishing C-CDA templates as CSV answered {got!r}, expected {want!r}"

    after_refusal = _versions(healthlake, profile_id)
    assert after_refusal == [0], f"after the refused publish the profile lists versions {after_refusal!r}, not [0]"
    code, message = _rejection(
        lambda: healthlake.get_data_transformation_profile(ProfileId=profile_id, ProfileVersion=1)
    )
    assert code == "ResourceNotFoundException", f"reading version 1 after the refused publish answered code {code!r}"
    assert message.startswith("Profile '") and message.endswith("' version 1 not found"), (
        f"reading version 1 after the refused publish answered message {message!r}, "
        "expected \"Profile '<id>' version 1 not found\""
    )

    published = healthlake.publish_data_transformation_profile(ProfileId=profile_id, SourceFormat="CCDA")
    assert published["Version"] == 1, f"the CCDA publish created version {published['Version']!r}, expected 1"
    assert published["SourceFormat"] == "CCDA", f"the publish reported SourceFormat {published['SourceFormat']!r}"

    v1 = healthlake.get_data_transformation_profile(ProfileId=profile_id, ProfileVersion=1)
    assert v1["ProfileMapping"] == _TEMPLATES, f"version 1 holds mapping {v1['ProfileMapping']!r}, not the draft's"
    listed = _versions(healthlake, profile_id)
    assert listed == [0, 1], f"after the CCDA publish the profile lists versions {listed!r}, expected [0, 1]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
