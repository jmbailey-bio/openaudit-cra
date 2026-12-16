"""CRA Art. 14(2),(4). Local timing aid, never a filing or legal determination."""
import argparse
import calendar
import datetime as dt
import re
from .safety import require, encoded

UTC = dt.timezone.utc
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
                   r"(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")


def parse(value):
    """Require known UTC offsets. Refuse leap seconds and precision loss."""
    require(type(value) is str and STAMP.fullmatch(value) and not value.endswith("-00:00"))
    return dt.datetime.fromisoformat(value.upper()).astimezone(UTC)


def stamp(t):
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def valid(value):
    try:
        parse(value)
        return True
    except (ValueError, OverflowError):
        return False


def month(t):
    ordinal = t.month % 12 + 1
    year = t.year + int(t.month == 12)
    return t.replace(year=year, month=ordinal, day=min(t.day, calendar.monthrange(year, ordinal)[1]))


def calendar_end(anchor, unit, zone, holidays):
    # Optional, explicit working-calendar calculation. No implicit system timezone.
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    require(type(zone) is str and re.fullmatch(r"UTC|Europe/[A-Za-z_]{1,40}", zone))
    require(type(holidays) in (list, tuple) and len(holidays) <= 366)
    require(all(type(h) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", h) for h in holidays))
    closed = {dt.date.fromisoformat(h) for h in holidays}
    try:
        tz = UTC if zone == "UTC" else ZoneInfo(zone)
    except ZoneInfoNotFoundError:
        raise ValueError("Working timezone unavailable") from None
    day = anchor.astimezone(tz).date()
    due = day + dt.timedelta(days=14) if unit == "14d" else month(day)
    while due.weekday() >= 5 or due in closed:
        due += dt.timedelta(days=1)
    end = dt.datetime.combine(due + dt.timedelta(days=1), dt.time(), tzinfo=tz)
    require(end.replace(fold=1).utcoffset() == end.utcoffset())
    return {"working_date": due.isoformat(), "zone": zone, "end_exclusive_utc": stamp(end),
            "assumption": "Operator supplied a complete holiday calendar. Check local applicability."}


def deadlines(awareness, *, kind="both", early_warning=None, measure_available=None, notified=None,
              zone=None, holidays=None):
    require(kind in ("both", "vulnerability", "incident"))
    require((zone is None) == (holidays is None))
    require((kind != "vulnerability" or notified is None) and
            (kind != "incident" or measure_available is None))
    start = parse(awareness)
    early = parse(early_warning) if early_warning is not None else None
    second = parse(notified) if notified is not None else None
    require(early is None or early >= start)
    require(second is None or second >= (early or start))
    horizon = start + dt.timedelta(hours=72)
    portal = early + dt.timedelta(hours=48) if early else None
    report = {
        "article": "EU 2024/2847 Article 14(2),(4)", "kind": kind,
        "awareness_utc": stamp(start), "early_warning_24h_utc": stamp(start + dt.timedelta(hours=24)),
        "notification_72h_utc": stamp(horizon),
        "early_warning_sent_utc": stamp(early) if early else None,
        "reported_portal_48h_utc": stamp(portal) if portal else None,
        "review_by_utc": stamp(min(portal, horizon) if portal else horizon),
        "timer_warning": "A reported SRP timer of 48h from early warning can differ from 72h from awareness. "
                         "Check both. Never extend 72h. No live portal verification.",
        "limits": "Act without undue delay. Check applicability and information already supplied. "
                  "UTC event-time targets are planning aids. Confirm working days and local cutoffs "
                  "under Regulation 1182/71 Art. 3. No filing or legal advice.",
        "final": {},
    }
    for track, unit, source, value in (
        ("vulnerability", "14d", "measure_available", measure_available),
        ("incident", "1mo", "notified", notified),
    ):
        if kind not in ("both", track):
            continue
        record = report["final"][track] = {"trigger": source, "interval": unit, "trigger_utc": None,
                                           "target_utc": None, "status": "missing_trigger"}
        if value is None:
            continue
        anchor = parse(value)
        end = anchor + dt.timedelta(days=14) if unit == "14d" else month(anchor)
        record.update(trigger_utc=stamp(anchor), target_utc=stamp(end), status="calculated")
        if anchor < start:
            record["warning"] = "Measure predates awareness. Escalate for immediate review."
        if zone is not None:
            record["calendar"] = calendar_end(anchor, unit, zone, holidays)
    if zone is not None:
        require(any("calendar" in r for r in report["final"].values()))
    return report


class Options(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("Unsupported arguments")


def command(args):
    p = Options(prog="openaudit-cra art14-clock", allow_abbrev=False,
                description="Offline Article 14 timeline. Missing anchors produce null targets.")
    p.add_argument("--awareness", required=True, help="RFC 3339, explicit zone")
    p.add_argument("--kind", choices=("vulnerability", "incident", "both"), default="both")
    p.add_argument("--early-warning", help="Actual early warning time, for reported timer comparison")
    p.add_argument("--measure-available", help="First available corrective or mitigating measure")
    p.add_argument("--notified", help="Actual stage-two incident notification")
    p.add_argument("--zone", help="UTC or Europe/City, requires an explicit holiday calendar")
    p.add_argument("--holidays", help="ISO dates separated by commas, or none to assert no relevant holidays")
    for flag in ("--awareness", "--kind", "--early-warning", "--measure-available", "--notified", "--zone",
                 "--holidays"):
        require(sum(a.split("=", 1)[0] == flag for a in args) <= 1)
    opts = vars(p.parse_args(args))
    h = opts["holidays"]
    if h is not None:
        opts["holidays"] = [] if h == "none" else h.split(",")
    print(encoded(deadlines(**opts)).decode())
    return 0
