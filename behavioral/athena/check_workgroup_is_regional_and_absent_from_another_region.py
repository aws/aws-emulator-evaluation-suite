"""workgroup-is-regional-and-absent-from-another-region."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workgroup-is-regional-and-absent-from-another-region"
GROUP = "workgroup"
SERVICES = ['athena']


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """A workgroup lives in the Region it was created in: the same name reads back there and is not
    found from a second Region.
    """
    here = ctx.client("athena")
    other_region = "us-east-2" if ctx.region != "us-east-2" else "us-east-1"
    there = ctx.client("athena", region=other_region)
    name = ctx.unique_name("sim2real-behav-wg-")
    here.create_work_group(Name=name, Description="home", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: here.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))
    assert here.get_work_group(WorkGroup=name)["WorkGroup"]["Name"] == name

    try:
        leaked = there.get_work_group(WorkGroup=name)["WorkGroup"]
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("InvalidRequestException", "WorkGroup is not found."), err
    else:
        raise AssertionError(f"{other_region} reads the {ctx.region} workgroup: {leaked!r}")
    listed = []
    token = None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = there.list_work_groups(**kwargs)
        listed += [w["Name"] for w in page["WorkGroups"]]
        token = page.get("NextToken")
        if not token:
            break
    assert name not in listed, f"{other_region} lists the {ctx.region} workgroup {name}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
