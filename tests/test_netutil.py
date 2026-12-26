import ipaddress

import pytest

from app.netutil import analyze, normalize, parse_batch, render_file


def codes(warns):
    return [w.code for w in warns]


def net(s):
    return ipaddress.ip_network(s, strict=False)


def test_normalize_host_bits():
    assert normalize("10.10.20.5/24")[:1] == ("10.10.20.0/24",)
    assert normalize("10.10.20.5/24")[2] is True


def test_normalize_unchanged():
    assert normalize("10.10.20.0/24")[2] is False


def test_single_ip_has_no_suffix():
    assert normalize(" 10.23.23.2/32 ")[0] == "10.23.23.2"


def test_ipv6_compressed():
    assert normalize("2001:DB8:0:0::1/128")[0] == "2001:db8::1"


def test_zone_id_rejected():
    pytest.raises(ValueError, normalize, "fe80::1%eth0")


def test_special_and_broad_together():
    assert codes(analyze(net("127.0.0.0/8"), [], 16, 48)) == ["SPECIAL", "BROAD"]
    assert codes(analyze(net("224.0.0.0/4"), [], 16, 48)) == ["SPECIAL", "BROAD"]


def test_invalid():
    pytest.raises(ValueError, normalize, "10.300.1.1")
    pytest.raises(ValueError, normalize, "hello")


def test_warn_covered_by():
    assert codes(analyze(net("10.10.20.7"), [net("10.10.20.0/24")], 16, 48)) == ["COVERED_BY"]


def test_warn_covers():
    assert codes(analyze(net("10.10.0.0/16"), [net("10.10.20.7")], 16, 48)) == ["COVERS"]


def test_no_cross_version_cover():
    assert codes(analyze(net("10.0.0.1"), [net("::/0")], 16, 48)) == []


def test_warn_broad():
    assert "BROAD" in codes(analyze(net("10.0.0.0/15"), [], 16, 48))
    assert "BROAD" not in codes(analyze(net("10.0.0.0/16"), [], 16, 48))
    assert "BROAD" in codes(analyze(net("2001:db8::/47"), [], 16, 48))


@pytest.mark.parametrize(
    "v", ["0.0.0.0/0", "::/0", "127.0.0.1", "224.0.0.1", "169.254.1.1", "fe80::1", "240.0.0.1"]
)
def test_warn_special(v):
    assert "SPECIAL" in codes(analyze(net(v), [], 16, 48))


def test_default_route_not_broad():
    assert "BROAD" not in codes(analyze(net("0.0.0.0/0"), [], 16, 48))


def test_private_not_special():
    assert "SPECIAL" not in codes(analyze(net("10.1.1.1"), [], 16, 48))


def test_parse_batch_dirty_paste():
    out = parse_batch(
        "10.0.0.1\r\n\r\n  10.0.0.1 \n10.300.1.1\n192.168.1.0/24\n10.9.9.9", ["10.9.9.9"], 16, 48
    )
    assert [p.status for p in out] == ["ok", "duplicate", "invalid", "ok", "duplicate"]


def test_parse_batch_values_and_warnings():
    out = parse_batch("10.10.20.5/24\n10.10.20.9", [], 16, 48)
    assert out[0].value == "10.10.20.0/24" and codes(out[0].warnings) == ["NORMALIZED"]
    assert out[1].status == "ok" and codes(out[1].warnings) == ["COVERED_BY"]
    bad = parse_batch("nope", [], 16, 48)[0]
    assert bad.value is None and bad.network is None and bad.status == "invalid"


def test_render_sorted_and_terminated():
    assert (
        render_file(["2001:db8::1", "10.10.20.0/24", "10.2.0.0/16", "10.10.20.0/25"], True)
        == "10.2.0.0/16\n10.10.20.0/24\n10.10.20.0/25\n2001:db8::1\n"
    )


def test_render_excludes_v6():
    assert render_file(["2001:db8::1", "10.0.0.1"], False) == "10.0.0.1\n"


def test_render_empty():
    assert render_file([], True) == ""


@pytest.mark.parametrize("raw,value", [
    ("::ffff:10.1.2.3", "10.1.2.3"),
    ("::ffff:10.1.2.3/128", "10.1.2.3"),
    ("::ffff:0.0.0.0/96", "0.0.0.0/0"),
    ("::ffff:10.0.0.0/104", "10.0.0.0/8"),
    ("::FFFF:192.168.1.9/120", "192.168.1.0/24"),
    ("::ffff:a01:203", "10.1.2.3"),
])
def test_ipv4_mapped_converted(raw, value):
    v, n, changed = normalize(raw)
    assert (v, n.version, changed) == (value, 4, True)


@pytest.mark.parametrize("raw", ["::ffff:0:0/95", "::/0", "2001:db8::1", "::1", "64:ff9b::a01:203"])
def test_not_mapped_stays_ipv6(raw):
    assert normalize(raw)[1].version == 6


def test_mapped_warning_in_batch():
    out = parse_batch("::ffff:10.0.0.1\n10.0.0.1", [], 16, 48)
    assert out[0].value == "10.0.0.1" and "converti en IPv4" in out[0].warnings[0].message
    assert out[1].status == "duplicate"


def test_unmap_address():
    import ipaddress
    from app.netutil import unmap_address
    assert str(unmap_address(ipaddress.ip_address("::ffff:1.2.3.4"))) == "1.2.3.4"
    assert str(unmap_address(ipaddress.ip_address("2001:db8::1"))) == "2001:db8::1"
    assert str(unmap_address(ipaddress.ip_address("1.2.3.4"))) == "1.2.3.4"
