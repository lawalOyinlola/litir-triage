"""The lab's Mailpit cannot send mail on or listen beyond the Mac (task 23, D-164 to D-166)."""

from pathlib import Path

import yaml

COMPOSE = Path(__file__).resolve().parents[1] / "compose.yml"
# Every Mailpit setting that makes it connect to another host (its runtime options page).
OUTBOUND = (
    "MP_SMTP_RELAY",  # relay and release, auto-relay, matching
    "MP_SMTP_FORWARD",
    "MP_WEBHOOK",
    "MP_ENABLE_SPAMASSASSIN",
    "MP_ENABLE_RSPAMD",
    "MP_DATABASE",  # a remote rqlite database
    "MP_ALLOW_INTERNAL_HTTP_REQUESTS",
)


def services() -> dict:
    return yaml.safe_load(COMPOSE.read_text())["services"]


def test_only_mailpit_runs() -> None:
    assert set(services()) == {"mailpit"}


def test_no_setting_outside_the_checked_ones() -> None:
    # env_file, entrypoint, command, extends, volumes and the rest could carry a relay or a
    # webhook past the checks below, so the service may hold only the keys they read.
    assert set(services()["mailpit"]) <= {"image", "ports", "environment", "restart"}
    assert set(yaml.safe_load(COMPOSE.read_text())) <= {"name", "services"}


def test_image_is_pinned_by_digest() -> None:
    assert "@sha256:" in services()["mailpit"]["image"]


def test_ports_listen_on_localhost_only() -> None:
    ports = services()["mailpit"]["ports"]
    assert ports
    assert all(isinstance(port, str) and port.startswith("127.0.0.1:") for port in ports)


def test_nothing_sends_mail_on_or_calls_out() -> None:
    environment = services()["mailpit"].get("environment", {})
    assert not [key for key in environment if key.startswith(OUTBOUND)]
    assert environment.get("MP_DISABLE_VERSION_CHECK") == "true"
