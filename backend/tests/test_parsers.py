"""Parser tests: syslog, JSON Lines, CSV, Zeek conn.log and timestamps."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.services.parsers import (
    detect_format,
    parse_events,
    parse_timestamp,
)

REFERENCE = datetime(2026, 3, 15, 12, 0, 0)
SYSLOG_REFERENCE = datetime(2026, 12, 21, 10, 0, 0)


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------
def test_parse_timestamp_iso_z_suffix() -> None:
    parsed = parse_timestamp("2026-03-15T10:11:12Z", REFERENCE)
    assert parsed == datetime(2026, 3, 15, 10, 11, 12)
    assert parsed.tzinfo is None


def test_parse_timestamp_with_offset_is_converted_to_utc() -> None:
    parsed = parse_timestamp("2026-03-15T12:11:12+02:00", REFERENCE)
    assert parsed == datetime(2026, 3, 15, 10, 11, 12)


def test_parse_timestamp_epoch_seconds_and_milliseconds() -> None:
    seconds = 1_773_576_000  # 2026-03-15T12:00:00Z
    assert parse_timestamp(seconds, REFERENCE - timedelta(hours=1)) == datetime(2026, 3, 15, 12, 0, 0)
    assert parse_timestamp(seconds * 1000, REFERENCE - timedelta(hours=1)) == datetime(2026, 3, 15, 12, 0, 0)
    assert parse_timestamp(str(seconds), REFERENCE - timedelta(hours=1)) == datetime(2026, 3, 15, 12, 0, 0)


def test_parse_timestamp_classic_syslog_rolls_back_year_when_in_future() -> None:
    january_reference = datetime(2026, 1, 2, 0, 5, 0)
    parsed = parse_timestamp("Dec 31 23:55:00", january_reference)
    assert parsed == datetime(2025, 12, 31, 23, 55, 0)
    parsed_same_year = parse_timestamp("Jan  1 23:55:00", january_reference)
    assert parsed_same_year == datetime(2026, 1, 1, 23, 55, 0)


def test_parse_timestamp_falls_back_for_garbage_or_missing() -> None:
    assert parse_timestamp(None, REFERENCE) == REFERENCE
    assert parse_timestamp("not-a-date", REFERENCE) == REFERENCE
    assert parse_timestamp("", REFERENCE) == REFERENCE


# ---------------------------------------------------------------------------
# Syslog
# ---------------------------------------------------------------------------
SYSLOG_CONTENT = "\n".join(
    [
        "Dec 21 09:16:05 db-01 sshd[2211]: Failed password for invalid user postgres from 192.0.2.77 port 55100 ssh2",
        "Dec 21 09:16:20 db-01 sshd[2211]: Failed password for dba_ops from 192.0.2.77 port 55103 ssh2",
        "Dec 21 09:17:30 db-01 sshd[2211]: Accepted publickey for svc_backup from 192.0.2.77 port 55901 ssh2",
        "Dec 21 09:18:00 db-01 sudo: svc_backup : TTY=pts/1 ; PWD=/home/svc_backup ; USER=root ; COMMAND=/bin/bash -c 'chmod +x /tmp/.x && /tmp/.x --escalate'",
        "Dec 21 09:18:30 db-01 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:16:3e:aa:bb:cc SRC=192.0.2.77 DST=10.10.2.15 PROTO=TCP SPT=41000 DPT=445 WINDOW=1024 SYN",
        "this line is not syslog at all",
        "2026-12-21T09:19:00Z app-02 sshd[2901]: Accepted publickey for svc_backup from 10.10.2.15 port 40221 ssh2",
    ]
)


def test_syslog_extracts_structured_fields() -> None:
    parsed = parse_events(SYSLOG_CONTENT, fmt="syslog", reference=SYSLOG_REFERENCE)
    events = parsed["events"]
    assert parsed["format"] == "syslog"
    assert parsed["lines_skipped"] == 1
    assert len(events) == 6

    failed = events[0]
    assert failed["timestamp"] == datetime(2026, 12, 21, 9, 16, 5)
    assert failed["host"] == "db-01"
    assert failed["action"] == "failed_login"
    assert failed["user"] == "postgres"
    assert failed["source_ip"] == "192.0.2.77"
    assert failed["dest_port"] == 22
    assert failed["protocol"] == "ssh"
    assert failed["source_type"] == "auth"
    assert failed["process"] == "sshd"

    second_failed = events[1]
    assert second_failed["action"] == "failed_login"
    assert second_failed["user"] == "dba_ops"


def test_syslog_accepted_login_marks_login_success() -> None:
    events = parse_events(SYSLOG_CONTENT, fmt="syslog", reference=SYSLOG_REFERENCE)["events"]
    accepted = next(event for event in events if event["action"] == "login_success")
    assert accepted["user"] == "svc_backup"
    assert accepted["source_ip"] == "192.0.2.77"
    assert accepted["host"] == "db-01"
    assert accepted["source_type"] == "auth"


def test_syslog_sudo_line_becomes_privileged_command() -> None:
    events = parse_events(SYSLOG_CONTENT, fmt="syslog", reference=SYSLOG_REFERENCE)["events"]
    sudo = next(event for event in events if event["action"] == "privileged_command")
    assert sudo["user"] == "svc_backup"
    assert sudo["process"] == "sudo"
    assert "/tmp/.x --escalate" in sudo["message"]


def test_syslog_ufw_block_becomes_firewall_event() -> None:
    events = parse_events(SYSLOG_CONTENT, fmt="syslog", reference=SYSLOG_REFERENCE)["events"]
    blocked = next(event for event in events if event["action"] == "connection_blocked")
    assert blocked["source_ip"] == "192.0.2.77"
    assert blocked["dest_ip"] == "10.10.2.15"
    assert blocked["dest_port"] == 445
    assert blocked["protocol"] == "tcp"
    assert blocked["source_type"] == "firewall"
    assert blocked["host"] == "db-01"


def test_syslog_accepts_iso_timestamps_and_sorts_events() -> None:
    content = "\n".join(
        [
            "2026-12-21T09:19:00Z app-02 sshd[2901]: Accepted publickey for svc_backup from 10.10.2.15 port 40221 ssh2",
            "2026-12-21T09:10:00Z app-01 sshd[2901]: Failed password for root from 192.0.2.77 port 40000 ssh2",
        ]
    )
    events = parse_events(content, fmt="syslog", reference=REFERENCE)["events"]
    assert [event["host"] for event in events] == ["app-01", "app-02"]
    assert events[0]["timestamp"] == datetime(2026, 12, 21, 9, 10, 0)


# ---------------------------------------------------------------------------
# JSON Lines
# ---------------------------------------------------------------------------
def test_json_lines_alias_fields_and_skips_bad_lines() -> None:
    content = "\n".join(
        [
            '{"@timestamp": "2026-03-15T10:00:00Z", "hostname": "web-01", "src": "203.0.113.50", "dst": "10.10.1.20", "dst_port": "443", "proto": "tcp", "bytes_out": "1200", "event_type": "web_request"}',
            "not json at all",
            "[1, 2, 3]",
            '{"timestamp": "2026-03-15T10:00:05Z", "host": "web-01", "username": "deploy", "message": "Failed password for deploy from 203.0.113.50 port 51234 ssh2"}',
        ]
    )
    parsed = parse_events(content, fmt="json", reference=REFERENCE)
    events = parsed["events"]
    assert parsed["lines_skipped"] == 2
    assert len(events) == 2

    first = events[0]
    assert first["source_ip"] == "203.0.113.50"
    assert first["dest_ip"] == "10.10.1.20"
    assert first["dest_port"] == 443
    assert first["protocol"] == "tcp"
    assert first["bytes_out"] == 1200.0
    assert first["action"] == "web_request"
    assert first["host"] == "web-01"
    assert first["source_type"] == "json"

    second = events[1]
    assert second["action"] == "failed_login"
    assert second["user"] == "deploy"
    assert second["dest_port"] == 22
    assert second["protocol"] == "ssh"


def test_json_lines_drops_non_ip_addresses_and_fills_message() -> None:
    content = (
        '{"timestamp": "2026-03-15T10:00:00Z", "host": "app-01", "source_ip": "not-an-ip", '
        '"dest_ip": "10.0.0.5", "action": "login_success", "user": "alice"}'
    )
    events = parse_events(content, fmt="json", reference=REFERENCE)["events"]
    event = events[0]
    assert event["source_ip"] is None
    assert event["dest_ip"] == "10.0.0.5"
    assert "login_success" in event["message"]
    assert "10.0.0.5" in event["message"]
    assert event["user"] == "alice"


def test_json_lines_missing_timestamp_uses_reference() -> None:
    events = parse_events('{"host": "app-01", "action": "flow"}', fmt="json", reference=REFERENCE)["events"]
    assert events[0]["timestamp"] == REFERENCE


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
CSV_CONTENT = "\n".join(
    [
        "timestamp,source_ip,dest_ip,dest_port,protocol,action,host,user,bytes_in,bytes_out,duration_sec,message",
        "2026-03-15T10:00:00Z,10.10.3.44,203.0.113.99,443,tcp,flow,ws-14,j.okafor,30000,45000,0.8,HTTPS POST https://c2-sync.evil/api/checkin",
        "2026-03-15T10:00:20Z,10.10.3.44,203.0.113.200,443,https,flow,ws-14,j.okafor,1200000,420000000,300,HTTPS POST https://exfil-drop.bad/upload",
    ]
)


def test_csv_flows_are_parsed_with_numeric_fields() -> None:
    parsed = parse_events(CSV_CONTENT, fmt="csv", reference=REFERENCE)
    events = parsed["events"]
    assert len(events) == 2
    assert parsed["lines_skipped"] == 0

    beacon = events[0]
    assert beacon["source_ip"] == "10.10.3.44"
    assert beacon["dest_ip"] == "203.0.113.99"
    assert beacon["dest_port"] == 443
    assert beacon["source_type"] == "network"
    assert beacon["host"] == "ws-14"
    assert beacon["user"] == "j.okafor"
    assert beacon["bytes_in"] == 30000.0
    assert beacon["bytes_out"] == 45000.0
    assert beacon["duration_sec"] == 0.8

    exfil = events[1]
    assert exfil["bytes_out"] == 420_000_000.0
    assert exfil["duration_sec"] == 300.0


def test_csv_short_row_and_blank_lines_are_tolerated() -> None:
    content = "timestamp,source_ip,dest_ip,dest_port\n\n2026-03-15T10:00:00Z,10.0.0.1,10.0.0.2,22\n"
    events = parse_events(content, fmt="csv", reference=REFERENCE)["events"]
    assert len(events) == 1
    assert events[0]["dest_port"] == 22
    assert events[0]["source_type"] == "network"
    assert events[0]["action"] == "flow"


# ---------------------------------------------------------------------------
# Zeek conn.log
# ---------------------------------------------------------------------------
ZEEK_CONTENT = "\n".join(
    [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\thistory\tlocal_orig\tlocal_resp\tmissed_bytes\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tstring\tbool\tbool\tcount\tcount\tcount\tcount\tcount",
        "1773576000.000000\tC1\t10.10.0.5\t51000\t203.0.113.99\t443\ttcp\tssl\t1.25\t45000\t30000\tSF\tShADadfF\tT\tF\t0\t10\t5000\t10\t4000",
        "1773576120.000000\tC2\t10.10.0.5\t51001\t10.10.0.9\t445\ttcp\t-\t0.0\t0\t0\tS0\tS\tT\tF\t0\t1\t60\t0\t0",
        "malformed-short-row",
    ]
)


def test_zeek_conn_log_maps_fields_and_connection_state() -> None:
    parsed = parse_events(ZEEK_CONTENT, fmt="zeek", reference=REFERENCE)
    events = parsed["events"]
    assert len(events) == 2
    assert parsed["lines_skipped"] == 1

    ok = events[0]
    assert ok["source_type"] == "zeek"
    assert ok["timestamp"] == datetime(2026, 3, 15, 12, 0, 0)
    assert ok["source_ip"] == "10.10.0.5"
    assert ok["dest_ip"] == "203.0.113.99"
    assert ok["dest_port"] == 443
    assert ok["protocol"] == "tcp"
    assert ok["bytes_out"] == 45000.0
    assert ok["bytes_in"] == 30000.0
    assert ok["duration_sec"] == 1.25
    assert ok["action"] == "flow"

    blocked = events[1]
    assert blocked["action"] == "connection_blocked"
    assert "→" in blocked["message"]


# ---------------------------------------------------------------------------
# Format detection & the parse_events entrypoint
# ---------------------------------------------------------------------------
def test_detect_format_recognises_all_supported_formats() -> None:
    assert detect_format(ZEEK_CONTENT) == "zeek"
    assert detect_format('{"a": 1}\n{"b": 2}') == "json"
    assert detect_format(CSV_CONTENT) == "csv"
    assert detect_format(SYSLOG_CONTENT) == "syslog"
    assert detect_format("") == "syslog"


def test_parse_events_auto_detects_and_summarises() -> None:
    for content, expected in (
        (SYSLOG_CONTENT, "syslog"),
        (CSV_CONTENT, "csv"),
        (ZEEK_CONTENT, "zeek"),
    ):
        parsed = parse_events(content, fmt="auto", reference=REFERENCE)
        assert parsed["format"] == expected
        assert parsed["lines_received"] >= len(parsed["events"])


def test_parse_events_rejects_unsupported_format() -> None:
    with pytest.raises(ValueError, match="Unsupported log format"):
        parse_events("hello", fmt="xml", reference=REFERENCE)


def test_parse_events_strips_utf8_bom() -> None:
    content = "\ufeff" + CSV_CONTENT
    parsed = parse_events(content, fmt="csv", reference=REFERENCE)
    assert len(parsed["events"]) == 2
