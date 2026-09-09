from __future__ import annotations

import pytest

from soctriage.indicators import (
    IndicatorType,
    IpScope,
    defang,
    extract,
    ip_scope,
    refang,
    registrable_domain,
)


def values(text: str, kind: IndicatorType) -> set[str]:
    return {i.value for i in extract(text) if i.type == kind}


class TestRefang:
    @pytest.mark.parametrize(
        "defanged,expected",
        [
            ("evil[.]com", "evil.com"),
            ("evil(.)com", "evil.com"),
            ("evil[dot]com", "evil.com"),
            ("hxxp://evil.com", "http://evil.com"),
            ("hxxps://evil.com", "https://evil.com"),
            ("user[at]evil.com", "user@evil.com"),
            ("http[:]//evil.com", "http://evil.com"),
        ],
    )
    def test_conventions(self, defanged, expected):
        assert refang(defanged) == expected

    def test_defang_round_trip(self):
        assert refang(defang("https://evil.example.com/a")) == "https://evil.example.com/a"

    def test_defanged_output_has_no_clickable_scheme(self):
        assert "http://" not in defang("http://evil.com")


class TestExtraction:
    def test_urls(self):
        assert values("go to https://a.example.com/x?y=1 now", IndicatorType.URL) == {
            "https://a.example.com/x?y=1"
        }

    def test_trailing_punctuation_is_trimmed(self):
        assert values("see https://a.example.com/x.", IndicatorType.URL) == {
            "https://a.example.com/x"
        }

    def test_url_host_is_also_reported_as_a_domain(self):
        assert "a.example.com" in values("https://a.example.com/x", IndicatorType.DOMAIN)

    def test_defanged_input_is_extracted(self):
        assert values("hxxps://evil[.]top/a", IndicatorType.URL) == {"https://evil.top/a"}

    def test_hashes_by_length(self):
        text = (
            "d41d8cd98f00b204e9800998ecf8427e "
            "da39a3ee5e6b4b0d3255bfef95601890afd80709 "
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        assert values(text, IndicatorType.MD5)
        assert values(text, IndicatorType.SHA1)
        assert values(text, IndicatorType.SHA256)

    def test_hashes_are_lowercased(self):
        assert values("D41D8CD98F00B204E9800998ECF8427E", IndicatorType.MD5) == {
            "d41d8cd98f00b204e9800998ecf8427e"
        }

    def test_filenames_are_not_domains(self):
        assert not values("open invoice.docx and report.pdf", IndicatorType.DOMAIN)

    def test_header_syntax_is_not_a_domain(self):
        assert not values("dmarc=fail header.from=x smtp.mailfrom=y", IndicatorType.DOMAIN)

    def test_email_local_part_is_not_a_domain(self):
        domains = values("contact j.kowalski@contoso.com", IndicatorType.DOMAIN)
        assert "j.kowalski" not in domains

    def test_invalid_tld_is_rejected(self):
        assert not values("host.notarealtld", IndicatorType.DOMAIN)

    def test_invalid_ipv4_octets_are_rejected(self):
        assert not values("999.1.1.1", IndicatorType.IPV4)

    def test_results_are_deduplicated(self):
        found = extract("evil.top evil.top https://evil.top/ https://evil.top/")
        assert len(found) == len(set(found))

    def test_extraction_is_sorted_and_stable(self):
        text = "b.example.com a.example.com 1.1.1.1"
        assert extract(text) == extract(text)
        assert extract(text) == sorted(extract(text))


class TestIpScope:
    @pytest.mark.parametrize(
        "address,expected",
        [
            ("10.20.1.15", IpScope.PRIVATE),
            ("192.168.1.1", IpScope.PRIVATE),
            ("172.16.0.1", IpScope.PRIVATE),
            ("127.0.0.1", IpScope.LOOPBACK),
            ("169.254.1.1", IpScope.LINK_LOCAL),
            ("224.0.0.1", IpScope.MULTICAST),
            ("203.0.113.45", IpScope.DOCUMENTATION),
            ("198.51.100.7", IpScope.DOCUMENTATION),
            ("192.0.2.1", IpScope.DOCUMENTATION),
            ("1.1.1.1", IpScope.PUBLIC),
            ("2001:db8::1", IpScope.DOCUMENTATION),
        ],
    )
    def test_classification(self, address, expected):
        assert ip_scope(address) == expected

    def test_non_address_returns_none(self):
        assert ip_scope("not-an-ip") is None

    def test_internal_addresses_are_still_extracted(self):
        # An analyst needs the internal host; it is usually the victim.
        assert "10.20.1.15" in values("relay 10.20.1.15", IndicatorType.IPV4)


class TestRegistrableDomain:
    @pytest.mark.parametrize(
        "host,expected",
        [
            ("login.secure-verify.top", "secure-verify.top"),
            ("a.b.c.example.com", "example.com"),
            ("example.com", "example.com"),
            ("mail.example.co.uk", "example.co.uk"),
            ("shop.example.com.pl", "example.com.pl"),
        ],
    )
    def test_extraction(self, host, expected):
        assert registrable_domain(host) == expected
