"""Unit tests of the password health rules (FR-09)."""

from __future__ import annotations

from uuid import uuid4

from vaultkeeper.vault.data.models import VaultEntry
from vaultkeeper.vault.domain.health import build_report

OWNER = uuid4()
STRONG = "tilt-orbit-grassy-mango-velvet-42"


def entry(title: str, password: str, username: str = "") -> VaultEntry:
    return VaultEntry(owner=OWNER, title=title, password=password, username=username)


def test_weak_passwords_are_reported_with_an_explanation():
    report = build_report([entry("Forum", "Summer2024!"), entry("Bank", STRONG)])
    assert [w.title for w in report.weak] == ["Forum"]
    weak = report.weak[0]
    assert weak.score < 3 and weak.warning and weak.crack_time


def test_password_containing_the_username_is_weak():
    report = build_report([entry("Mail", "mariorossi1990", username="mariorossi")])
    assert len(report.weak) == 1


def test_reused_passwords_are_grouped_without_exposing_them():
    report = build_report(
        [entry("A", STRONG), entry("B", STRONG), entry("C", STRONG + "x"), entry("D", "")]
    )
    assert len(report.reused) == 1
    assert [title for _, title in report.reused[0].entries] == ["A", "B"]
    assert STRONG not in repr(report)
    assert report.total == 4 and report.without_password == 1
    assert report.reused_entries == 2 and report.healthy == 1


def test_empty_vault_is_healthy():
    report = build_report([])
    assert report.total == report.healthy == 0 and not report.weak and not report.reused
