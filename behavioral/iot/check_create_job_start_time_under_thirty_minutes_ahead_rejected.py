"""create-job-start-time-under-thirty-minutes-ahead-rejected."""
from __future__ import annotations

import datetime
import email.utils
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-start-time-under-thirty-minutes-ahead-rejected"
GROUP = "jobs"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _minute(at: datetime.datetime) -> str:
    """``at`` in the YYYY-MM-DDTHH:MM form the API takes and reports."""
    return at.strftime("%Y-%m-%dT%H:%M")


def _clear_of_minute_edge() -> None:
    """Return once the clock is away from a minute boundary, so the bounds the refusal states
    are computed in the same minute the request is sent; raise if it never gets there."""
    for _ in range(20):
        second = datetime.datetime.now(datetime.timezone.utc).second
        if 3 <= second <= 50:
            return
        # fixed-wait: a short step past the minute boundary; the bound is the minute, not a period
        time.sleep(1.0)
    raise AssertionError("the clock did not move clear of a minute boundary within 20 one-second steps")


def _one_year_later(at: datetime.datetime) -> datetime.datetime:
    """``at`` one calendar year on, with 29 February clamped to 28 February."""
    try:
        return at.replace(year=at.year + 1)
    except ValueError:
        return at.replace(year=at.year + 1, day=28)


def _refusal_with_date(fn) -> tuple:
    """The (code, message, server time) of the refusal ``fn`` meets; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        date = exc.response.get("ResponseMetadata", {}).get("HTTPHeaders", {}).get("date")
        if not date:
            raise AssertionError(f"the refusal carried no Date header: {exc.response!r}") from exc
        served = email.utils.parsedate_to_datetime(date).astimezone(datetime.timezone.utc)
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), served
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A scheduled job's startTime must lie at least thirty minutes ahead: one twenty-five minutes
    out is refused and no job exists under its id, while the same job forty-five minutes out is
    created SCHEDULED.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_SchedulingConfig.html
    """
    iot = ctx.client("iot")
    tag_list = [{"Key": "sim2real", "Value": CHECK}]

    thing = ctx.unique_name("sim2real-jobsoon-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    def create(job_id, start):
        return iot.create_job(jobId=job_id, targets=[thing_arn], document='{"operation": "noop"}',
                              targetSelection="SNAPSHOT", tags=tag_list,
                              schedulingConfig={"startTime": start})

    early = ctx.unique_name("sim2real-jobsoon-")
    ctx.on_cleanup(_teardown(lambda: iot.delete_job(jobId=early, force=True),
                             "ResourceNotFoundException"))
    _clear_of_minute_edge()
    asked = _minute(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=25))
    code, message, served = _refusal_with_date(lambda: create(early, asked))
    lowest = _minute(served + datetime.timedelta(minutes=30))
    highest = _minute(_one_year_later(served))
    expected = (
        f"1 validation error detected: Provided StartTime {asked} UTC must be after {lowest} UTC "
        f"and before {highest} UTC."
    )
    assert (code, message) == ("InvalidRequestException", expected), (
        f"a startTime twenty-five minutes ahead answered {(code, message)!r}, expected "
        f"InvalidRequestException {expected!r}"
    )

    absent = _refusal(lambda: iot.describe_job(jobId=early))
    assert absent == ("ResourceNotFoundException", f"Job {early} cannot be found."), (
        f"after the refused create, DescribeJob on its id answered {absent!r}, "
        f"expected ResourceNotFoundException"
    )

    later = ctx.unique_name("sim2real-jobsoon-")
    past_bound = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=45)
    create(later, _minute(past_bound))
    ctx.on_cleanup(_teardown(lambda: iot.delete_job(jobId=later, force=True),
                             "ResourceNotFoundException"))
    status = iot.describe_job(jobId=later)["job"]["status"]
    assert status == "SCHEDULED", (
        f"the same job with a startTime forty-five minutes ahead reports {status!r}, expected SCHEDULED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
