"""deployment-strategy-tag-operations-rejected-after-delete."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-strategy-tag-operations-rejected-after-delete"
GROUP = "tagging"
SERVICES = ["appconfig", "sts"]


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _ignore_not_found(fn):
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment strategy's ARN accepts TagResource/UntagResource while the strategy exists;
    once deleted, GetDeploymentStrategy and the three tag operations on that ARN refuse with
    ResourceNotFoundException and AWS's exact messages."""
    appconfig = ctx.client("appconfig")
    account_id = ctx.client("sts").get_caller_identity()["Account"]

    strategy_id = appconfig.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-ds-"),
        DeploymentDurationInMinutes=10,
        GrowthFactor=25.0,
    )["Id"]
    ctx.on_cleanup(
        lambda: _ignore_not_found(lambda: appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id))
    )
    strategy_arn = f"arn:aws:appconfig:{ctx.region}:{account_id}:deploymentstrategy/{strategy_id}"

    appconfig.tag_resource(ResourceArn=strategy_arn, Tags={"team": "integrations", "stage": "canary"})
    tags_now = appconfig.list_tags_for_resource(ResourceArn=strategy_arn)["Tags"]
    assert tags_now == {"team": "integrations", "stage": "canary"}, (
        f"expected both applied tags, got {tags_now!r}"
    )

    appconfig.untag_resource(ResourceArn=strategy_arn, TagKeys=["stage"])
    tags_after_untag = appconfig.list_tags_for_resource(ResourceArn=strategy_arn)["Tags"]
    assert tags_after_untag == {"team": "integrations"}, (
        f"expected only 'team' to survive UntagResource, got {tags_after_untag!r}"
    )

    appconfig.delete_deployment_strategy(DeploymentStrategyId=strategy_id)
    deleted_code, deleted_message = _error(
        lambda: appconfig.get_deployment_strategy(DeploymentStrategyId=strategy_id)
    )
    assert deleted_code == "ResourceNotFoundException", (
        f"expected the strategy to be gone after delete, got {deleted_code}: {deleted_message!r}"
    )
    gone_message = f"DeploymentStrategy with Id {strategy_id} could not be found."
    assert deleted_message == gone_message, (
        f"GetDeploymentStrategy after delete: expected {gone_message!r}, got {deleted_message!r}"
    )

    expected_message = f"Resource with ARN {strategy_arn} could not be found for account {account_id}."

    list_code, list_message = _error(lambda: appconfig.list_tags_for_resource(ResourceArn=strategy_arn))
    assert list_code == "ResourceNotFoundException", (
        f"ListTagsForResource on a deleted strategy's ARN: expected ResourceNotFoundException, got {list_code}"
    )
    assert list_message == expected_message, (
        f"ListTagsForResource: expected {expected_message!r}, got {list_message!r}"
    )

    tag_code, tag_message = _error(
        lambda: appconfig.tag_resource(ResourceArn=strategy_arn, Tags={"team": "integrations"})
    )
    assert tag_code == "ResourceNotFoundException", (
        f"TagResource on a deleted strategy's ARN: expected ResourceNotFoundException, got {tag_code}"
    )
    assert tag_message == expected_message, (
        f"TagResource: expected {expected_message!r}, got {tag_message!r}"
    )

    untag_code, untag_message = _error(
        lambda: appconfig.untag_resource(ResourceArn=strategy_arn, TagKeys=["team"])
    )
    assert untag_code == "ResourceNotFoundException", (
        f"UntagResource on a deleted strategy's ARN: expected ResourceNotFoundException, got {untag_code}"
    )
    assert untag_message == expected_message, (
        f"UntagResource: expected {expected_message!r}, got {untag_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
