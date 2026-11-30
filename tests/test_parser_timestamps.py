"""Parser-boundary timestamp normalization: UTC ISO-8601 everywhere."""
from __future__ import annotations

from conftest import write

from parsers.linux_parser import parse_linux_logs
from parsers.timestamps import normalize_timestamp
from parsers.win_event_parser import parse_all_windows_logs


def test_explicit_offset_is_converted_to_utc():
    # -0500 style, as Windows SystemTime may carry.
    assert normalize_timestamp("2026-05-10T13:58:31-0500") == "2026-05-10T18:58:31Z"
    # +05:30 style.
    assert normalize_timestamp("2026-05-10T13:58:31+05:30") == "2026-05-10T08:28:31Z"


def test_naive_timestamp_is_assumed_utc():
    # No timezone in the source string: treated as UTC, not local time.
    assert normalize_timestamp("2026-05-10T13:58:31") == "2026-05-10T13:58:31Z"
    assert normalize_timestamp("2026-05-10T13:58:31.5") == "2026-05-10T13:58:31.5Z"


def test_already_normalized_value_is_idempotent():
    once = normalize_timestamp("2026-05-10T13:58:31-0400")
    assert normalize_timestamp(once) == once
    assert normalize_timestamp("2026-05-10T17:58:31Z") == "2026-05-10T17:58:31Z"
    # Fraction width is preserved for already canonical stamps.
    assert normalize_timestamp("2026-05-10T01:10:02.310Z") == "2026-05-10T01:10:02.310Z"
    assert normalize_timestamp("2026-05-10T02:10:00.111000Z") == "2026-05-10T02:10:00.111000Z"


def test_windows_systemtime_with_offset_is_normalized(tmp_path, out_dir):
    xml = """<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4688</EventID>
    <TimeCreated SystemTime="2026-05-10T02:21:19.008-05:00"/>
    <Computer>FILE-BO-01</Computer>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="CommandLine">whoami</Data>
  </EventData>
</Event>
</Events>"""
    path = tmp_path / "raw" / "FILE-BO-01" / "windows"
    path.mkdir(parents=True)
    (path / "events.xml").write_text(xml, encoding="utf-8")

    data = parse_all_windows_logs(str(tmp_path / "raw"), str(out_dir))

    events = data["FILE-BO-01"]
    assert events[0]["timestamp"] == "2026-05-10T07:21:19.008Z"


def test_windows_systemtime_utc_stamps_round_trip(tmp_path, out_dir):
    xml = """<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4688</EventID>
    <TimeCreated SystemTime="2026-05-10T01:10:02.310Z"/>
    <Computer>HOST-WIN-A</Computer>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="CommandLine">whoami</Data>
  </EventData>
</Event>
</Events>"""
    path = tmp_path / "raw" / "HOST-WIN-A" / "windows"
    path.mkdir(parents=True)
    (path / "events.xml").write_text(xml, encoding="utf-8")

    data = parse_all_windows_logs(str(tmp_path / "raw"), str(out_dir))

    # Already canonical: byte-identical round trip.
    assert data["HOST-WIN-A"][0]["timestamp"] == "2026-05-10T01:10:02.310Z"


def test_web_clf_timestamps_keep_their_source_form(tmp_path, out_dir):
    host = tmp_path / "raw" / "WEB-BO-01"
    host.mkdir(parents=True)
    write(
        str(host / "web_access.log"),
        [
            '203.0.113.9 - - [10/May/2026:13:58:31 -0400] "GET /phpmyadmin/ HTTP/1.1" 404 233 "-" "Nikto/2.5.0"',
        ],
    )

    data = parse_linux_logs(str(tmp_path / "raw"), str(out_dir))

    # CLF stamps are embedded verbatim in committed synthetic-replay tool
    # results; normalizing them would invalidate the replays (see the
    # parsers/timestamps.py module docstring).
    web = data["WEB-BO-01"]["web_access"]
    assert web[0]["timestamp"] == "10/May/2026:13:58:31 -0400"


def test_yearless_and_epoch_stamps_are_left_untouched():
    # No year in the source format: cannot be normalized without guessing.
    assert normalize_timestamp("May 10 14:02:01") == "May 10 14:02:01"
    # Epoch seconds are not wall-clock strings.
    assert normalize_timestamp("1778420744") == "1778420744"
