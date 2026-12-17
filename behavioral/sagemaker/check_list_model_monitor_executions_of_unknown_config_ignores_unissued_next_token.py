"""list-model-monitor-executions-of-unknown-config-ignores-unissued-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-model-monitor-executions-of-unknown-config-ignores-unissued-next-token"
GROUP = "pagination"
SERVICES = ["sagemaker"]

# Base64 of a phrase no listing ever handed out, so it can only be a token the caller made up.
_MADE_UP_TOKEN = "bW9uaXRvci1leGVjdXRpb25zLXBhZ2UtdGhhdC13YXMtbmV2ZXItc2VydmVk"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _listing(sm, config: str, **extra) -> tuple[list, str | None]:
    resp = sm.list_model_monitor_executions(ModelMonitorConfigNameOrArn=config, **extra)
    return resp["ModelMonitorExecutionSummaries"], resp.get("NextToken")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetModelMonitorConfig refuses a never-created configuration with ResourceNotFound, yet
    ListModelMonitorExecutions for it answers an empty last page, with or without a NextToken it
    never issued, by name or ARN.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_ListModelMonitorExecutions.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-mmx-")
    arn = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:model-monitor-config/{name}"

    code, message = _refusal(lambda: sm.get_model_monitor_config(ModelMonitorConfigNameOrArn=name))
    assert (
        code == "ResourceNotFound"
        and message.startswith("Config [arn:aws:sagemaker:")
        and message.endswith(f":model-monitor-config/{name}] does not exist")
    ), (
        f"reading a configuration that was never created gave {(code, message)!r}"
    )

    for label, ref in (("name", name), ("ARN", arn)):
        plain = _listing(sm, ref, MaxResults=1)
        assert plain == ([], None), (
            f"listing by {label} with no token gave {len(plain[0])} summaries, token {plain[1]!r}"
        )
        tokened = _listing(sm, ref, MaxResults=1, NextToken=_MADE_UP_TOKEN)
        assert tokened == ([], None), (
            f"listing by {label} with a made-up NextToken gave {len(tokened[0])} summaries, "
            f"token {tokened[1]!r}; without it the page was empty and final"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
