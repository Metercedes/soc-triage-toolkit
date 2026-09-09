from __future__ import annotations

import json
from pathlib import Path

import pytest

from soctriage.cli import main
from soctriage.email_analysis import analyse_file
from soctriage.report import timeline, to_dict, to_markdown

FIXTURES = Path(__file__).parent / "fixtures"
PHISH = FIXTURES / "phishing_credential_harvest.eml"
BENIGN = FIXTURES / "benign_internal_mail.eml"


@pytest.fixture(scope="module")
def phish():
    return analyse_file(PHISH)


@pytest.fixture(scope="module")
def benign():
    return analyse_file(BENIGN)


def checks(report) -> set[str]:
    return {o.check for o in report.observations}


class TestHeaderParsing:
    def test_addresses(self, phish):
        assert phish.from_addresses == ["no-reply@microsoft-account-services.top"]
        assert phish.reply_to_addresses == ["billing-recovery@mail-refund-desk.top"]
        assert phish.return_path == "bounce@sendgrid-relay-99.top"

    def test_display_name(self, phish):
        assert phish.display_name == "Microsoft 365 Support"

    def test_authentication_results_are_parsed(self, phish):
        assert phish.authentication_results == {
            "spf": "softfail",
            "dkim": "fail",
            "dmarc": "fail",
            "compauth": "fail",
        }

    def test_benign_authentication_passes(self, benign):
        assert benign.authentication_results["spf"] == "pass"
        assert benign.authentication_results["dmarc"] == "pass"


class TestReceivedChain:
    def test_chain_is_ordered_oldest_first(self, phish):
        timestamps = [h.timestamp for h in phish.received_chain]
        assert timestamps == sorted(timestamps)

    def test_origin_hop_is_first(self, phish):
        assert phish.received_chain[0].source_ip == "198.51.100.7"

    def test_hop_hosts_are_parsed(self, phish):
        assert phish.received_chain[1].from_host == "relay-out.sendgrid-relay-99.top"
        assert phish.received_chain[1].by_host == "mx01.contoso.com"

    def test_internal_hop_is_classified_private(self, phish):
        assert phish.received_chain[-1].ip_scope == "private"


class TestObservations:
    def test_reply_to_mismatch(self, phish):
        assert "reply-to mismatch" in checks(phish)

    def test_envelope_sender_mismatch(self, phish):
        assert "envelope sender mismatch" in checks(phish)

    def test_authentication_failures_reported(self, phish):
        assert {"dmarc fail", "spf softfail", "dkim fail"} <= checks(phish)

    def test_link_text_disagrees_with_target(self, phish):
        assert "link text disagrees with target" in checks(phish)

    def test_attachment_flagged(self, phish):
        assert "attachment" in checks(phish)

    def test_benign_message_raises_no_high_findings(self, benign):
        assert not [o for o in benign.observations if o.severity == "high"]

    def test_benign_message_has_no_mismatch_findings(self, benign):
        assert "reply-to mismatch" not in checks(benign)
        assert "envelope sender mismatch" not in checks(benign)


class TestAttachments:
    def test_hashes_are_computed(self, phish):
        attachment = phish.attachments[0]
        assert len(attachment.sha256) == 64
        assert len(attachment.md5) == 32
        assert attachment.size_bytes > 0

    def test_double_extension_is_recognised(self, phish):
        assert phish.attachments[0].filename == "Mailbox_Report.pdf.zip"
        assert phish.attachments[0].concern

    @pytest.mark.parametrize(
        "filename,expected",
        [
            ("payload.exe", "executable or script content"),
            ("macro.docm", "office format capable of carrying macros"),
            ("bundle.zip", "archive, contents not inspected"),
            ("invoice.pdf.exe", "executable or script content"),
            ("report.pdf", None),
        ],
    )
    def test_classification(self, filename, expected):
        from soctriage.email_analysis import _classify_attachment

        assert _classify_attachment(filename) == expected


class TestReporting:
    def test_markdown_contains_the_sections_an_analyst_needs(self, phish):
        markdown = to_markdown(phish)
        for heading in (
            "## Message",
            "## Findings",
            "## Authentication",
            "## Delivery path",
            "## Attachments",
            "## Indicators",
            "## Suggested next steps",
        ):
            assert heading in markdown

    def test_markdown_defangs_every_url(self, phish):
        markdown = to_markdown(phish)
        assert "https://login-microsoft.secure-verify.top" not in markdown
        assert "hxxps://login-microsoft[.]secure-verify[.]top" in markdown

    def test_markdown_does_not_defang_hashes(self, phish):
        assert phish.attachments[0].sha256 in to_markdown(phish)

    def test_json_is_serialisable(self, phish):
        assert json.loads(json.dumps(to_dict(phish), default=str))

    def test_findings_are_ordered_by_severity(self, phish):
        severities = [o["severity"] for o in to_dict(phish)["observations"]]
        rank = {"high": 0, "notable": 1, "low": 2, "info": 3}
        assert severities == sorted(severities, key=lambda s: rank[s])

    def test_timeline_is_chronological(self, phish):
        entries = timeline(phish)
        assert [e["timestamp"] for e in entries] == sorted(e["timestamp"] for e in entries)

    def test_benign_report_states_that_nothing_was_found(self, benign):
        assert "No header, attachment or link inconsistencies" in to_markdown(benign)


class TestCli:
    def test_email_markdown(self, capsys):
        assert main(["email", str(PHISH)]) == 0
        assert "## Findings" in capsys.readouterr().out

    def test_email_json(self, capsys):
        assert main(["email", str(PHISH), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["subject"]

    def test_timeline(self, capsys):
        assert main(["timeline", str(PHISH)]) == 0
        assert "mail hop" in capsys.readouterr().out

    def test_ioc(self, tmp_path, capsys):
        notes = tmp_path / "notes.txt"
        notes.write_text("hxxps://evil[.]top/a and 8.8.8.8")
        assert main(["ioc", str(notes), "--defang"]) == 0
        output = capsys.readouterr().out
        assert "hxxps://evil[.]top/a" in output
        assert "8[.]8[.]8[.]8" in output

    def test_missing_file_is_an_error(self, capsys):
        assert main(["email", "/nonexistent.eml"]) == 2

    def test_report_can_be_written_to_a_file(self, tmp_path):
        out = tmp_path / "report.md"
        assert main(["email", str(PHISH), "-o", str(out)]) == 0
        assert "## Findings" in out.read_text()


class TestRobustness:
    def test_empty_message(self, tmp_path):
        path = tmp_path / "empty.eml"
        path.write_bytes(b"")
        report = analyse_file(path)
        assert report.subject == ""
        assert to_markdown(report)

    def test_headers_only(self, tmp_path):
        path = tmp_path / "headers.eml"
        path.write_bytes(b"Subject: hello\nFrom: a@b.com\n\n")
        assert analyse_file(path).from_addresses == ["a@b.com"]

    def test_malformed_date_does_not_raise(self, tmp_path):
        path = tmp_path / "bad.eml"
        path.write_bytes(b"Date: not a date\nSubject: x\n\nbody\n")
        assert analyse_file(path).date is None

    def test_undecodable_body_does_not_raise(self, tmp_path):
        path = tmp_path / "bin.eml"
        path.write_bytes(b"Subject: x\nContent-Type: text/plain\n\n\xff\xfe\x00binary\n")
        assert to_markdown(analyse_file(path))


class TestBrandImpersonation:
    @staticmethod
    def _report(tmp_path, display_name, address):
        path = tmp_path / "m.eml"
        path.write_bytes(f"From: {display_name} <{address}>\nSubject: x\n\nbody\n".encode())
        return analyse_file(path)

    def test_brand_from_unrelated_domain_is_flagged(self, tmp_path):
        report = self._report(tmp_path, "Microsoft Support", "no-reply@ms-verify.top")
        assert "brand impersonation" in {o.check for o in report.observations}

    def test_brand_from_its_own_domain_is_not_flagged(self, tmp_path):
        report = self._report(tmp_path, "Microsoft 365", "no-reply@microsoftonline.com")
        assert "brand impersonation" not in {o.check for o in report.observations}

    def test_ordinary_personal_name_is_not_flagged(self, tmp_path):
        report = self._report(tmp_path, "Anna Nowak", "a.nowak@contoso.com")
        assert not [o for o in report.observations if o.severity == "high"]

    def test_address_embedded_in_display_name_is_flagged(self, tmp_path):
        report = self._report(tmp_path, '"billing@contoso.com"', "attacker@evil.top")
        assert "display name impersonation" in {o.check for o in report.observations}


class TestReadmeExampleIsCurrent:
    """The README shows real output, so it has to keep matching real output."""

    def test_every_example_row_appears_in_the_real_report_in_order(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        rows = [
            line.strip()
            for line in readme.splitlines()
            if line.startswith("| high |") or line.startswith("| notable |")
        ]
        assert rows, "README no longer shows an example findings table"

        report = to_markdown(analyse_file(PHISH))
        position = -1
        for row in rows:
            found = report.find(row)
            assert found != -1, f"README row is not in the real output: {row[:70]}"
            assert found > position, f"README row is out of order: {row[:70]}"
            position = found
