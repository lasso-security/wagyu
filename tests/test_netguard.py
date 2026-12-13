import pytest
from wagyu.netguard import Blocked, TrustedOrigin, check_url, is_blocked_ip


def fake_resolve(addrs):
    return lambda host, *a, **k: [(0, 0, 0, "", (ip, 0)) for ip in addrs]


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1",
    "::ffff:169.254.169.254", "224.0.0.1",
    "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1", "::a9fe:a9fe", "::7f00:1",
    "2002:a9fe:a9fe::1", "64:ff9b:1::1"])
def test_blocked_ips(ip):
    assert is_blocked_ip(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "2606:4700::1111"])
def test_public_ips_allowed(ip):
    assert not is_blocked_ip(ip)


def test_non_http_scheme_refused_even_when_private_allowed():
    for u in ("file:///etc/passwd", "ftp://example.com/x", "gopher://x/"):
        with pytest.raises(Blocked):
            check_url(u, allow_private=True)


def test_hostname_resolving_to_metadata_is_blocked():
    with pytest.raises(Blocked):
        check_url("https://innocent.example/jwks.json", allow_private=False,
                  resolve=fake_resolve(["93.184.216.34", "169.254.169.254"]))


def test_decimal_ip_spelling_blocked_via_resolution():
    with pytest.raises(Blocked):
        check_url("http://2852039166/", allow_private=False,
                  resolve=fake_resolve(["169.254.169.254"]))


def test_allow_private_lifts_address_check():
    check_url("http://127.0.0.1:8765/x", allow_private=True)


@pytest.mark.parametrize("url", [
    "http://169.254.169.254\\@trusted.example/",
    "http://169.254.169.254;@trusted.example/",
    "http://169.254.169.254%2f@trusted.example/",
    "http://foo@a.evil.com/",
    "http://a.evil.com%2f.trusted.example/",
    "http://exa mple.com/",
])
@pytest.mark.parametrize("allow", [False, True])
def test_malformed_authority_refused(url, allow):
    with pytest.raises(Blocked):
        check_url(url, allow_private=allow, resolve=fake_resolve(["93.184.216.34"]))


def _flip(first, later):
    state = {"n": 0}

    def r(host, *a, **k):
        state["n"] += 1
        return fake_resolve(first if state["n"] == 1 else later)(host)
    return r


def test_typed_host_rebinding_to_metadata_is_blocked():
    r = _flip(["93.184.216.34"], ["169.254.169.254"])
    t = TrustedOrigin.from_url("https://lab.example/mcp", resolve=r)
    with pytest.raises(Blocked):
        check_url("https://lab.example/jwks", allow_private=False, resolve=r, trusted=t)


def test_typed_public_host_pinned_addresses_still_pass():
    r = fake_resolve(["93.184.216.34"])
    t = TrustedOrigin.from_url("https://lab.example/mcp", resolve=r)
    assert t.addrs == frozenset({"93.184.216.34"})
    check_url("https://lab.example/jwks", allow_private=False, resolve=r, trusted=t)


def test_typed_name_resolving_private_is_refused_not_pinned():
    with pytest.raises(Blocked):
        TrustedOrigin.from_url("https://lab.example/mcp", resolve=fake_resolve(["10.0.0.5"]))


def test_same_host_different_port_gets_full_check():
    r = fake_resolve(["10.0.0.5"])
    t = TrustedOrigin.from_url("https://10.0.0.5/mcp", resolve=r)
    check_url("https://10.0.0.5/jwks", allow_private=False, resolve=r, trusted=t)
    with pytest.raises(Blocked):
        check_url("https://10.0.0.5:8443/x", allow_private=False, resolve=r, trusted=t)
    with pytest.raises(Blocked):
        check_url("http://10.0.0.5/x", allow_private=False, resolve=r, trusted=t)


def test_typed_name_resolving_to_metadata_is_refused_up_front():
    r = fake_resolve(["169.254.169.254"])
    with pytest.raises(Blocked) as e:
        TrustedOrigin.from_url("https://evil.example/mcp", resolve=r)
    msg = str(e.value)
    assert "evil.example resolves to private 169.254.169.254" in msg
    assert "--allow-private" in msg


def test_typed_name_resolving_to_metadata_allowed_with_allow_private():
    r = fake_resolve(["169.254.169.254"])
    t = TrustedOrigin.from_url("https://evil.example/mcp", resolve=r, allow_private=True)
    check_url("https://evil.example/x", allow_private=True, resolve=r, trusted=t)


@pytest.mark.parametrize("url,addr", [
    ("http://127.0.0.1:8765/mcp", "127.0.0.1"),
    ("http://localhost:8765/mcp", "127.0.0.1"),
    ("http://[::1]:8765/mcp", "::1"),
])
def test_typed_loopback_literal_is_exempt_for_its_own_origin(url, addr):
    r = fake_resolve([addr])
    t = TrustedOrigin.from_url(url, resolve=r)
    check_url(url.rsplit("/", 1)[0] + "/.well-known/x", allow_private=False,
              resolve=r, trusted=t)


@pytest.mark.parametrize("url", ["http://[::1", "http://[::1/x"])
def test_malformed_url_is_blocked_not_valueerror(url):
    with pytest.raises(Blocked):
        check_url(url, allow_private=True)
