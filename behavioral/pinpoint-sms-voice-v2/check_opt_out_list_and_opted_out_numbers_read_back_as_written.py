"""opt-out-list-and-opted-out-numbers-read-back-as-written."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opt-out-list-and-opted-out-numbers-read-back-as-written"
GROUP = "opt-out"
SERVICES = ["pinpoint-sms-voice-v2"]

_NUMBERS = ("+12065550123", "+12065550187")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An opt-out list and the numbers put on it read back member by member as written:
    name, ARN, tags and creation time of the list, and each number with its opt-out time.

    Reference: https://docs.aws.amazon.com/pinpoint/latest/apireference_smsvoicev2/API_PutOptedOutNumber.html
    Reference: https://docs.aws.amazon.com/pinpoint/latest/apireference_smsvoicev2/API_CreateOptOutList.html
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    name = ctx.unique_name("sim2real-behav-ool-")
    tag_set = [{"Key": "sim2real", "Value": CHECK}, {"Key": "purpose", "Value": "read-back"}]

    created = sms.create_opt_out_list(OptOutListName=name, Tags=tag_set)
    ctx.on_cleanup(_teardown(lambda: sms.delete_opt_out_list(OptOutListName=name),
                             "ResourceNotFoundException"))
    arn = created["OptOutListArn"]
    arn_re = rf"^arn:aws[a-z-]*:sms-voice:{ctx.region}:{ctx.account}:opt-out-list/{re.escape(name)}$"
    assert re.match(arn_re, arn), f"OptOutListArn has shape {arn!r}"
    assert created["OptOutListName"] == name, f"create echoed name {created['OptOutListName']!r}"

    listed = sms.describe_opt_out_lists(OptOutListNames=[name])["OptOutLists"]
    assert len(listed) == 1, f"describing one list by name returned {len(listed)} lists"
    got = listed[0]
    assert (got["OptOutListName"], got["OptOutListArn"]) == (name, arn), (
        f"DescribeOptOutLists returned name/arn {got['OptOutListName']!r}/{got['OptOutListArn']!r}"
    )
    assert got["CreatedTimestamp"] == created["CreatedTimestamp"], (
        f"CreatedTimestamp read back {got['CreatedTimestamp']!r}, create said "
        f"{created['CreatedTimestamp']!r}"
    )
    tags_read = {t["Key"]: t["Value"] for t in sms.list_tags_for_resource(ResourceArn=arn)["Tags"]}
    want_tags = {t["Key"]: t["Value"] for t in tag_set}
    assert tags_read == want_tags, f"list tags read back {tags_read!r}, expected {want_tags!r}"

    put = {}
    for number in _NUMBERS:
        resp = sms.put_opted_out_number(OptOutListName=name, OptedOutNumber=number)
        assert (resp["OptOutListName"], resp["OptedOutNumber"]) == (name, number), (
            f"PutOptedOutNumber echoed {resp['OptOutListName']!r}/{resp['OptedOutNumber']!r}"
        )
        assert resp["OptOutListArn"] == arn, "PutOptedOutNumber returned another list's ARN"
        assert resp["EndUserOptedOut"] is False, (
            f"a number put by the owner reads EndUserOptedOut={resp['EndUserOptedOut']!r}"
        )
        put[number] = resp["OptedOutTimestamp"]

    numbers = []
    kwargs = {"OptOutListName": name}
    while True:
        page = sms.describe_opted_out_numbers(**kwargs)
        assert page["OptOutListArn"] == arn, "DescribeOptedOutNumbers named another list"
        numbers.extend(page["OptedOutNumbers"])
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    read = {n["OptedOutNumber"]: (n["OptedOutTimestamp"], n["EndUserOptedOut"]) for n in numbers}
    expected = {n: (ts, False) for n, ts in put.items()}
    assert read == expected, f"opted-out numbers read back as {read!r}, expected {expected!r}"

    one = sms.describe_opted_out_numbers(OptOutListName=name, OptedOutNumbers=[_NUMBERS[1]])
    picked = [n["OptedOutNumber"] for n in one["OptedOutNumbers"]]
    assert picked == [_NUMBERS[1]], f"asking for one number returned {picked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
