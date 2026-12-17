"""campaign-asset-calls-rejected-on-identifier-pattern-before-partner-state."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'campaign-asset-calls-rejected-on-identifier-pattern-before-partner-state'
GROUP = 'campaign-assets'
SERVICES = ['partnercentral-marketing']

# The service is served from us-east-1 only; other Regions publish no endpoint.
_REGION = "us-east-1"

# A well-formed call naming a campaign the caller never created passes field validation and is
# refused for the caller or the campaign: no Partner benefit (403) or no such campaign (404).
_PAST_VALIDATION = {"AccessDeniedException": 403, "ResourceNotFoundException": 404}

_CLIENT_TOKEN_PATTERN = "[\\x21-\\x7E]+"
_TEMPLATE_ID_PATTERN = "[\\w:/+=,.@-]+"
_EXPORT_TASK_PATTERN = "etsk-[A-Za-z0-9]{13}"
_ASSET_PATTERN = "ast-[0-9a-z]{13}"
_TAGGABLE_ARN_PATTERN = (
    "arn:[\\w+=/,.@-]+:partnercentral:[\\w+=/,.@-]*:[0-9]{12}:catalog/([a-zA-Z]+)/campaign/"
    "[\\w+=,.@-]+"
)


def _refusal(fn) -> dict:
    """The error body ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        body = exc.response
        return {
            "code": body["Error"]["Code"],
            "message": body["Error"]["Message"],
            "status": body["ResponseMetadata"]["HTTPStatusCode"],
            "reason": body.get("Reason"),
            "fields": body.get("FieldList"),
        }
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _pattern_refusal(op: str, field: str, pattern: str, got: dict) -> None:
    """Assert ``got`` is the single-field pattern ValidationException for ``field``."""
    want_msg = (
        f"1 validation error detected: Value at '{field}' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {pattern}"
    )
    assert (got["code"], got["message"]) == ("ValidationException", want_msg), (
        f"{op} with a malformed {field}: expected ValidationException {want_msg!r}, "
        f"got {got['code']!r} {got['message']!r}"
    )
    assert got["status"] == 400, f"{op} malformed {field}: HTTP {got['status']!r}, expected 400"
    assert got["reason"] == "FIELD_VALIDATION_FAILED", (
        f"{op} malformed {field}: Reason {got['reason']!r}, expected 'FIELD_VALIDATION_FAILED'"
    )
    want_fields = [
        {
            "Name": field,
            "Message": f"Member must satisfy regular expression pattern: {pattern}",
            "Code": "PATTERN_MISMATCH",
        }
    ]
    assert got["fields"] == want_fields, (
        f"{op} malformed {field}: FieldList {got['fields']!r}, expected {want_fields!r}"
    )


def _past_validation(op: str, got: dict) -> None:
    """Assert ``got`` is a refusal raised after field validation, not a field validation error."""
    assert got["code"] != "ValidationException" and got["reason"] != "FIELD_VALIDATION_FAILED", (
        f"{op} well-formed: refused by field validation: {got['code']!r} {got['reason']!r} "
        f"{got['fields']!r} {got['message']!r}"
    )
    assert _PAST_VALIDATION.get(got["code"]) == got["status"], (
        f"{op} well-formed on an unknown campaign: expected one of {_PAST_VALIDATION!r}, "
        f"got {got['code']!r} HTTP {got['status']!r} {got['message']!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Campaign asset and export calls reject a malformed identifier field by field before any
    caller or campaign check; the same call made well-formed passes field validation.
    """
    pcm = ctx.client("partnercentral-marketing", region=_REGION)
    campaign = "camp-" + ctx.unique_name("k")[-13:].replace("-", "x").ljust(13, "q")
    own_arn = f"arn:aws:partnercentral:{_REGION}:{ctx.account}:catalog/AWS/campaign/{campaign}"
    not_campaign_arn = f"arn:aws:partnercentral:{_REGION}:{ctx.account}:catalog/AWS/lead/{campaign}"
    task = "etsk-" + campaign[5:]
    asset = "ast-" + campaign[5:].lower()

    got = _refusal(lambda: pcm.get_campaign_asset_export_task(
        Catalog="AWS", CampaignIdentifier=campaign,
        CampaignAssetExportTaskIdentifier=task[:-1] + "!"))
    _pattern_refusal("GetCampaignAssetExportTask", "CampaignAssetExportTaskIdentifier",
                     _EXPORT_TASK_PATTERN, got)
    _past_validation("GetCampaignAssetExportTask", _refusal(
        lambda: pcm.get_campaign_asset_export_task(
            Catalog="AWS", CampaignIdentifier=campaign, CampaignAssetExportTaskIdentifier=task)))

    got = _refusal(lambda: pcm.start_campaign_asset_export_task(
        Catalog="AWS", CampaignIdentifier=campaign, ClientToken=campaign + " token"))
    _pattern_refusal("StartCampaignAssetExportTask", "ClientToken", _CLIENT_TOKEN_PATTERN, got)
    _past_validation("StartCampaignAssetExportTask", _refusal(
        lambda: pcm.start_campaign_asset_export_task(
            Catalog="AWS", CampaignIdentifier=campaign, ClientToken=campaign)))

    entries = [{"SourceAssetTemplateIdentifier": "blueprint-1"}]
    got = _refusal(lambda: pcm.batch_create_campaign_asset(
        Catalog="AWS", CampaignIdentifier=campaign,
        Entries=[{"SourceAssetTemplateIdentifier": "blueprint 1"}]))
    _pattern_refusal("BatchCreateCampaignAsset", "Entries.1.Member.SourceAssetTemplateIdentifier",
                     _TEMPLATE_ID_PATTERN, got)
    _past_validation("BatchCreateCampaignAsset", _refusal(
        lambda: pcm.batch_create_campaign_asset(
            Catalog="AWS", CampaignIdentifier=campaign, Entries=entries)))

    got = _refusal(lambda: pcm.deactivate_campaign_asset(
        Catalog="AWS", CampaignIdentifier=campaign, CampaignAssetIdentifier=asset.upper()))
    _pattern_refusal("DeactivateCampaignAsset", "CampaignAssetIdentifier", _ASSET_PATTERN, got)
    _past_validation("DeactivateCampaignAsset", _refusal(
        lambda: pcm.deactivate_campaign_asset(
            Catalog="AWS", CampaignIdentifier=campaign, CampaignAssetIdentifier=asset)))

    tag_list = [{"Key": "purpose", "Value": "refusal"}]
    got = _refusal(lambda: pcm.tag_resource(ResourceArn=not_campaign_arn, Tags=tag_list))
    _pattern_refusal("TagResource", "ResourceArn", _TAGGABLE_ARN_PATTERN, got)
    _past_validation("TagResource", _refusal(
        lambda: pcm.tag_resource(ResourceArn=own_arn, Tags=tag_list)))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
