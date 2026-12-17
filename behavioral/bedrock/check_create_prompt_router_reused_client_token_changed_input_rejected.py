"""create-prompt-router-reused-client-token-changed-input-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-prompt-router-reused-client-token-changed-input-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {out!r}")


def _delete_router(bedrock, arn: str) -> None:
    try:
        bedrock.delete_prompt_router(promptRouterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client token already used by CreatePromptRouter is refused when sent with different input,
    the router keeps its settings, the original input still replays, and the change under a new name
    succeeds.
    """
    bedrock = ctx.client("bedrock")
    lite = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-lite-v1:0"
    pro = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-pro-v1:0"
    models = [{"modelArn": lite}, {"modelArn": pro}]
    name = ctx.unique_name("sim2real-tokrouter-")
    token = ctx.unique_name("sim2real-token-")
    tag = [{"key": "sim2real", "value": CHECK}]

    arn = bedrock.create_prompt_router(
        clientRequestToken=token, promptRouterName=name, models=models,
        routingCriteria={"responseQualityDifference": 15.0}, fallbackModel={"modelArn": pro},
        tags=tag,
    )["promptRouterArn"]
    ctx.on_cleanup(lambda a=arn: _delete_router(bedrock, a))

    got = _refusal(
        lambda: bedrock.create_prompt_router(
            clientRequestToken=token, promptRouterName=name, models=models,
            routingCriteria={"responseQualityDifference": 40.0}, fallbackModel={"modelArn": pro},
            tags=tag,
        )
    )
    expected = (
        "ValidationException", "The client token was already used with different parameters."
    )
    assert got == expected, f"reused token with changed input: expected {expected!r}, got {got!r}"

    kept = bedrock.get_prompt_router(promptRouterArn=arn)
    replay = bedrock.create_prompt_router(
        clientRequestToken=token, promptRouterName=name, models=models,
        routingCriteria={"responseQualityDifference": 15.0}, fallbackModel={"modelArn": pro},
        tags=tag,
    )["promptRouterArn"]
    if replay != arn:
        ctx.on_cleanup(lambda a=replay: _delete_router(bedrock, a))
    assert replay == arn, f"the token with its original input returned {replay!r}, not {arn!r}"
    assert kept["routingCriteria"] == {"responseQualityDifference": 15.0}, (
        f"the refused request changed routingCriteria to {kept['routingCriteria']!r}"
    )

    other = ctx.unique_name("sim2real-tokrouter-")
    other_arn = bedrock.create_prompt_router(
        clientRequestToken=ctx.unique_name("sim2real-token-"), promptRouterName=other,
        models=models, routingCriteria={"responseQualityDifference": 40.0},
        fallbackModel={"modelArn": pro}, tags=tag,
    )["promptRouterArn"]
    ctx.on_cleanup(lambda a=other_arn: _delete_router(bedrock, a))
    control = bedrock.get_prompt_router(promptRouterArn=other_arn)
    assert control["routingCriteria"] == {"responseQualityDifference": 40.0}, (
        f"the control router read back routingCriteria {control['routingCriteria']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
