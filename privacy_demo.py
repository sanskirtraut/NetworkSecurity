#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Privacy and Secure Communication -- Interactive Demo
CSC 4227 / 6227 * Spring 2026

Covers (one module per example from the report):
  1. Metadata Leakage in Encrypted Traffic
  2. Secure Messaging -- Signal / Double Ratchet simulation
  3. Privacy Weaknesses in Network Protocols
  4. Traffic Analysis Attacks

Each module demonstrates:
  • Privacy goals and adversary capabilities
  • Technical mechanisms
  • Residual risks and trade-offs
"""

import hashlib
import hmac
import os
import random
import statistics
import time
from collections import namedtuple

# --- ANSI helpers (graceful fallback on Windows without ANSI support) --------

import sys
import io


def _setup_console():
    """Enable UTF-8 and ANSI on Windows. Only call from __main__."""
    if sys.platform == "win32":
        try:
            sys.stdout = io.TextIOWrapper(
                sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)
            sys.stderr = io.TextIOWrapper(
                sys.stderr.buffer, encoding="utf-8", errors="replace")
        except AttributeError:
            pass
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleMode(
                ctypes.windll.kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass

RED    = "\033[91m"
GREEN  = "\033[92m"
BLUE   = "\033[94m"
GREY   = "\033[90m"
YELLOW = "\033[93m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

BANNER = f"""
{BOLD}+==================================================================+
|     Privacy and Secure Communication -- Interactive Demo         |
|     CSC 4227 / 6227  *  Spring 2026                             |
+==================================================================+{RESET}
"""


def hr(title=""):
    bar = "-" * 66
    if title:
        print(f"\n{BOLD}{bar}\n  {title}\n{bar}{RESET}")
    else:
        print(f"{GREY}{bar}{RESET}")


def warn(msg):  print(f"  {RED}[!]{RESET} {msg}")
def ok(msg):    print(f"  {GREEN}[+]{RESET} {msg}")
def info(msg):  print(f"  {BLUE}[*]{RESET} {msg}")
def dim(msg):   print(f"  {GREY}{msg}{RESET}")
def pause():    input(f"\n  {GREY}[Press Enter to continue...]{RESET} ")


# --- Crypto primitives (stdlib only) ----------------------------------------

def hkdf(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    """Minimal HKDF using HMAC-SHA256 (RFC 5869)."""
    if not salt:
        salt = bytes(32)
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def xor_encrypt(key: bytes, plaintext: str) -> bytes:
    """XOR stream cipher (conceptual stand-in for AES-256-GCM)."""
    pad = hkdf(key, len(plaintext.encode()), info=b"enc")
    return bytes(a ^ b for a, b in zip(plaintext.encode(), pad))


def xor_decrypt(key: bytes, ct: bytes) -> str:
    pad = hkdf(key, len(ct), info=b"enc")
    return bytes(a ^ b for a, b in zip(ct, pad)).decode()


# ===========================================================================
# MODULE 1 -- Metadata Leakage in Encrypted Traffic
# ===========================================================================

Packet = namedtuple("Packet", [
    "src_ip", "dst_ip", "src_port", "dst_port",
    "size", "sni", "dns_query", "payload_preview"
])


def _rand_ephemeral_port():
    return random.randint(49152, 65535)


def demo_metadata_leakage():
    hr("MODULE 1 -- Metadata Leakage in Encrypted Traffic")
    print(f"""
  {BOLD}Privacy goals{RESET}  : Traffic-Flow Confidentiality, Identity Anonymity
  {BOLD}Adversary{RESET}      : Passive Eavesdropper (ISP, on-path observer)
                   Capability -- reads all packets; cannot modify them
  {BOLD}Key insight{RESET}    : Encryption hides payload content.
                   Metadata (IPs, ports, sizes, timing, SNI, DNS) stays visible.
""")
    pause()

    raw_request = (
        "GET /patient/labs?id=9981 HTTP/1.1\r\n"
        "Host: medicalportal.example.com\r\n"
        "Cookie: session=abc123xyz\r\n"
        "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9...\r\n"
        "Referer: https://google.com/search?q=blood+test+results\r\n"
    )

    # -- Scenario A: Plain HTTP -----------------------------------------------
    hr("Scenario A  |  Plain HTTP/1.1  (no encryption)")
    pkt_http = Packet(
        src_ip="192.168.1.42",  dst_ip="93.184.216.34",
        src_port=_rand_ephemeral_port(), dst_port=80,
        size=len(raw_request.encode()),
        sni=None, dns_query="medicalportal.example.com",
        payload_preview=raw_request[:120]
    )
    warn("Eavesdropper captures this packet in full:")
    print(f"""
    Src IP   : {pkt_http.src_ip}:{pkt_http.src_port}
    Dst IP   : {pkt_http.dst_ip}:{pkt_http.dst_port}  <- port 80 = plaintext HTTP
    DNS      : {pkt_http.dns_query}
    Size     : {pkt_http.size} bytes
    Payload  :
      {pkt_http.payload_preview.strip().replace(chr(13)+chr(10), chr(10)+'      ')}
""")
    warn("EXPOSED: patient ID, session cookie, auth token, Google search query via Referer")
    pause()

    # -- Scenario B: TLS 1.2 -------------------------------------------------
    hr("Scenario B  |  TLS 1.2  (payload encrypted, metadata leaks)")
    encrypted_blob = os.urandom(len(raw_request.encode()))
    pkt_tls12 = Packet(
        src_ip="192.168.1.42",  dst_ip="93.184.216.34",
        src_port=_rand_ephemeral_port(), dst_port=443,
        size=len(raw_request.encode()),
        sni="medicalportal.example.com",     # cleartext SNI in TLS 1.2
        dns_query="medicalportal.example.com",  # cleartext UDP
        payload_preview=f"<TLS 1.2 record: {encrypted_blob[:12].hex()}...>"
    )
    ok("Payload is now encrypted -- eavesdropper cannot read request body.")
    warn("But these fields remain in the clear:")
    print(f"""
    Src IP   : {pkt_tls12.src_ip}:{pkt_tls12.src_port}
    Dst IP   : {pkt_tls12.dst_ip}:{pkt_tls12.dst_port}
    TLS SNI  : {RED}{pkt_tls12.sni}{RESET}   <- plaintext in Client Hello
    DNS      : {RED}{pkt_tls12.dns_query}{RESET}   <- plaintext UDP port 53
    Size     : {pkt_tls12.size} bytes            <- request size reveals query type
    Payload  : {pkt_tls12.payload_preview}
""")
    warn("EXPOSED: hostname (medical portal), approximate request size, IP linkage")
    pause()

    # -- Scenario C: TLS 1.3 + ECH + DoH ------------------------------------
    hr("Scenario C  |  TLS 1.3 + Encrypted Client Hello + DNS-over-HTTPS")
    pkt_tls13 = Packet(
        src_ip="192.168.1.42",  dst_ip="93.184.216.34",
        src_port=_rand_ephemeral_port(), dst_port=443,
        size=len(raw_request.encode()),
        sni=f"<ECH-encrypted: {os.urandom(6).hex()}>",
        dns_query=f"<DoH encrypted: {os.urandom(6).hex()}>",
        payload_preview=f"<TLS 1.3 record: {os.urandom(12).hex()}...>"
    )
    ok("Payload encrypted.  SNI encrypted by ECH.  DNS encrypted by DoH.")
    warn("What the adversary STILL observes:")
    print(f"""
    Src IP   : {pkt_tls13.src_ip}:{pkt_tls13.src_port}
    Dst IP   : {pkt_tls13.dst_ip}:{pkt_tls13.dst_port}
    TLS SNI  : {pkt_tls13.sni}
    DNS      : {pkt_tls13.dns_query}
    Size     : {RED}{pkt_tls13.size} bytes{RESET}    <- still visible!
    Timing   : {RED}observable{RESET}                <- still visible!
""")
    warn("RESIDUAL RISK (HIGH): Packet-size fingerprinting still identifies sites without decryption.")
    pause()

    # -- Packet-size fingerprinting demo -------------------------------------
    hr("Live Demo  |  Packet-size Fingerprinting (no decryption needed)")
    print("  Generating 10-packet flow signatures for three HTTPS sessions...\n")

    profiles = {
        "Netflix (video)": [1400, 1400, 1400, 1400, 1400, 200, 1400, 1400, 400, 1400],
        "Medical portal":  [300, 1400, 580, 120, 300, 80,  40,  200, 300, 120],
        "Online banking":  [250, 150, 1400, 300, 120, 80, 300, 150, 120,  80],
    }

    for label, sizes in profiles.items():
        mean  = statistics.mean(sizes)
        stdev = statistics.stdev(sizes)
        total = sum(sizes)
        print(f"  {BOLD}{label}{RESET}")
        print(f"    Sizes : {sizes}")
        print(f"    Mean={mean:.0f}B  StdDev={stdev:.0f}B  Total={total}B")
        print()

    info("A classifier trained on these signatures identifies visits WITHOUT decryption.")
    info("Real attack accuracy >95% on Tor traffic (Wang et al., 2014).")
    print(f"""
  {BOLD}Trade-offs{RESET}
    Traffic padding     -> adds 20-40% bandwidth overhead
    Constant-rate send  -> highest privacy but impractical latency for most apps
    Tor + Obfs4         -> strong but still vulnerable to global flow correlation
""")


# ===========================================================================
# MODULE 2 -- Secure Messaging (Signal / Double Ratchet Simulation)
# ===========================================================================

class MessageChain:
    """
    One directional ratchet chain (sender or receiver side).
    Both sides must start from the SAME chain_key for decryption to work.
    """
    def __init__(self, chain_key: bytes, direction: str):
        self.direction = direction
        self._chain_key = chain_key
        self._n = 0
        self._log = []

    def _advance(self):
        new_ck  = hmac.new(self._chain_key, b"\x02", hashlib.sha256).digest()
        msg_key = hmac.new(self._chain_key, b"\x01", hashlib.sha256).digest()
        self._chain_key = new_ck
        return msg_key

    def send(self, plaintext: str):
        mk = self._advance()
        ct = xor_encrypt(mk, plaintext)
        n = self._n; self._n += 1
        self._log.append((n, "->", mk.hex()[:12]))
        return n, ct

    def receive(self, n: int, ct: bytes):
        mk = self._advance()
        pt = xor_decrypt(mk, ct)
        self._log.append((n, "<-", mk.hex()[:12]))
        return pt

    def print_log(self):
        for n, arrow, prefix in self._log:
            print(f"    msg#{n} {arrow}  key={prefix}...  [deleted after use]")


class DoubleRatchet:
    """
    Simplified Double Ratchet demo.
    Alice's sending chain and Bob's receiving chain share the same initial key
    (as they would after a real X3DH agreement), so encryption/decryption is
    consistent.
    """
    def __init__(self, root_key: bytes, name: str, is_initiator: bool):
        self.name = name
        self.root_key = root_key
        # Initiator (Alice) sends on chain A, receives on chain B.
        # Responder (Bob) does the opposite.
        chain_a = hkdf(root_key, 32, info=b"chain-A->B")
        chain_b = hkdf(root_key, 32, info=b"chain-B->A")
        if is_initiator:
            self._send = MessageChain(chain_a, "send")
            self._recv = MessageChain(chain_b, "recv")
        else:
            self._send = MessageChain(chain_b, "send")
            self._recv = MessageChain(chain_a, "recv")

    def send(self, plaintext: str):
        return self._send.send(plaintext)

    def receive(self, n: int, ct: bytes):
        return self._recv.receive(n, ct)

    def dh_ratchet(self, new_dh_input: bytes):
        """Simulate a DH ratchet step (break-in recovery)."""
        self.root_key = hkdf(self.root_key + new_dh_input, 32, info=b"root")
        self._send._chain_key = hkdf(self.root_key, 32, info=b"chain-A->B")
        self._recv._chain_key = hkdf(self.root_key, 32, info=b"chain-B->A")

    def print_key_log(self):
        for chain in (self._send, self._recv):
            chain.print_log()


def demo_secure_messaging():
    hr("MODULE 2 -- Secure Messaging (Signal Protocol Simulation)")
    print(f"""
  {BOLD}Privacy goals{RESET}  : Confidentiality * Forward Secrecy * Break-in Recovery * Deniability
  {BOLD}Adversary{RESET}      : Compromised Server, Passive Eavesdropper
  {BOLD}Key insight{RESET}    : TLS gives confidentiality but NOT forward secrecy.
                   Signal's Double Ratchet gives both simultaneously.
""")
    pause()

    # -- Step 1: X3DH key agreement ------------------------------------------
    hr("Step 1  |  X3DH Initial Key Agreement")
    alice_ik  = os.urandom(32)   # identity key (long-term)
    bob_ik    = os.urandom(32)
    bob_spk   = os.urandom(32)   # signed pre-key
    alice_ek  = os.urandom(32)   # ephemeral key (fresh per session)

    # DH1 = DH(alice_ik, bob_spk), DH2 = DH(alice_ek, bob_ik),
    # DH3 = DH(alice_ek, bob_spk) -- simulated via HKDF here
    shared = hkdf(alice_ik + bob_ik + alice_ek + bob_spk, 32, info=b"X3DH")

    print(f"""
  Alice identity key  : {alice_ik[:8].hex()}...
  Bob   identity key  : {bob_ik[:8].hex()}...
  Bob   signed pre-key: {bob_spk[:8].hex()}...
  Alice ephemeral key : {alice_ek[:8].hex()}...  (fresh, single-use)
""")
    ok(f"Shared root key derived: {shared[:8].hex()}...")
    info("Property: mutual authentication + forward secrecy from the first message.")
    info("Ephemeral key ensures past sessions stay safe even if long-term keys leak.")
    pause()

    # -- Step 2: Double Ratchet messaging ------------------------------------
    hr("Step 2  |  Double Ratchet -- per-message key derivation")
    alice = DoubleRatchet(shared, "Alice", is_initiator=True)
    bob   = DoubleRatchet(shared, "Bob",   is_initiator=False)

    conversation = [
        "Hi Bob, the meeting is tomorrow.",
        "Location: the usual place.",
        "Bring the encrypted drive.",
    ]

    print("  Alice sends three messages:\n")
    sent_msgs = []
    for msg in conversation:
        n, ct = alice.send(msg)
        sent_msgs.append((n, ct))
        print(f"  msg#{n}  plaintext  : \"{msg}\"")
        print(f"        ciphertext : {ct.hex()[:32]}...")
        print()

    info("Notice: each message uses a DIFFERENT derived key (the chain ratchets forward).")
    pause()

    hr("Step 3  |  Forward Secrecy -- compromising keys after the fact")
    print("""
  SCENARIO: Adversary compromises Bob's device after all three messages arrive.
  They recover the current chain state -- but old message keys are already deleted.
""")
    for n, ct in sent_msgs:
        pt = bob.receive(n, ct)
        print(f"  Bob decrypted msg#{n}: \"{pt}\"")

    print()
    print("  Bob's key log (all keys deleted immediately after decryption):")
    bob.print_key_log()
    print()

    warn("Adversary NOW seizes the device with current chain key.")
    info("RESULT: old message keys are gone -- cannot reconstruct msg#0, #1, or #2.")
    ok("FORWARD SECRECY confirmed: past messages remain confidential after compromise.")
    pause()

    # -- Step 4: Break-in recovery -------------------------------------------
    hr("Step 4  |  Break-in Recovery -- healing after compromise")
    print("""
  After compromise, the next DH ratchet step injects fresh randomness.
  Even if the adversary held the previous chain key, future messages
  use entirely new keys they cannot predict.
""")
    new_dh = os.urandom(32)
    old_root = alice.root_key[:8].hex()
    alice.dh_ratchet(new_dh)
    new_root = alice.root_key[:8].hex()

    print(f"  New DH contribution  : {new_dh[:8].hex()}...")
    print(f"  Root key before      : {old_root}...")
    print(f"  Root key after       : {new_root}...")
    print()
    ok("BREAK-IN RECOVERY: future messages use fresh keys unknown to the adversary.")
    print(f"""
  {BOLD}Residual risks{RESET}
    Endpoint compromise   -> if the device itself is seized, protocol strength is moot
    Key verification skip -> users rarely verify Safety Numbers -> MITM risk open
    Metadata at scale     -> Signal server still sees connection times + message sizes
    Regulatory pressure   -> client-side scanning proposals would undermine E2EE
""")


# ===========================================================================
# MODULE 3 -- Privacy Weaknesses in Network Protocols
# ===========================================================================

def demo_protocol_weaknesses():
    hr("MODULE 3 -- Privacy Weaknesses in Network Protocols")
    print(f"""
  {BOLD}Privacy goals{RESET}  : Identity Anonymity * Unlinkability * Data Confidentiality
  {BOLD}Adversary{RESET}      : Passive Eavesdropper, ISP, On-path Observer
  {BOLD}Key insight{RESET}    : Foundational protocols (DNS, HTTP, SMTP, IPv6) were designed
                   for functionality; they leak identity as a structural feature.
""")
    pause()

    # -- DNS -----------------------------------------------------------------
    hr("Protocol 1  |  DNS (Unencrypted)  --  HIGH RISK")
    domain = "medicalportal.example.com"
    plain_query = f"UDP:53  QUERY {domain} A ?"
    doh_query   = f"HTTPS POST /dns-query  body=<encrypted:{os.urandom(8).hex()}>"

    warn(f"Plaintext DNS query visible to ISP and any on-path observer:")
    print(f"    {RED}{plain_query}{RESET}\n")
    ok(f"DNS-over-HTTPS (DoH, RFC 8484):")
    print(f"    {GREEN}{doh_query}{RESET}\n")

    print(f"""  Weaknesses:
    • ISP and observer see every domain resolved (behavioural profile)
    • No origin authentication -> cache poisoning / DNS spoofing possible
    • Pre-ECH: DNS query exposes the hostname before TLS even starts

  Mitigations  : DoH (RFC 8484), DoT (RFC 7858), DNSSEC for integrity
  {RED}Residual risk{RESET}: DoH centralises all resolver knowledge at one HTTPS provider
""")
    pause()

    # -- HTTP ----------------------------------------------------------------
    hr("Protocol 2  |  HTTP/1.1 without TLS  --  HIGH RISK")
    http_req = (
        "GET /patient/labs?id=9981 HTTP/1.1\r\n"
        "Host: medicalportal.example.com\r\n"
        "Cookie: session=abc123xyz; auth=eyJhbGci...\r\n"
        "Referer: https://google.com/search?q=blood+test+high+results\r\n"
    )
    warn("On-path observer reads the full HTTP request:")
    for line in http_req.strip().split("\r\n"):
        print(f"    {RED}{line}{RESET}")
    print()
    warn("EXPOSED: patient record ID, session cookie, auth token, Google search query via Referer")
    ok("Mitigation: HTTPS (TLS 1.3) + HSTS preload forces encrypted-only transport")
    print(f"  {RED}Residual risk{RESET}: Server-side logging; endpoint compromise; Referer leaks origin\n")
    pause()

    # -- IPv6 EUI-64 ---------------------------------------------------------
    hr("Protocol 3  |  IPv6 SLAAC / EUI-64  --  MEDIUM RISK")
    mac          = "AA:BB:CC:DD:EE:FF"
    slaac_suffix = "AABB:CCFF:FEDD:EEFF"
    slaac_addr   = f"2001:db8:1234:5678:{slaac_suffix}"
    priv_addr    = f"2001:db8:1234:5678:{os.urandom(8).hex().upper()[:4]}:{os.urandom(8).hex().upper()[:4]}:{os.urandom(8).hex().upper()[:4]}:{os.urandom(8).hex().upper()[:4]}"

    print(f"  Device MAC address           : {RED}{mac}{RESET}")
    print(f"  IPv6 SLAAC address (EUI-64)  : {RED}{slaac_addr}{RESET}")
    print()
    warn("EUI-64 embeds the MAC address in the IPv6 address -- hardware fingerprint across all sessions!")
    ok(f"Privacy Extensions (RFC 8981) randomised address: {GREEN}{priv_addr}{RESET}")
    print(f"""
  Weaknesses:
    • Static IP enables cross-session tracking (violates Unlinkability)
    • SLAAC reveals hardware manufacturer via OUI
    • IP geolocation exposes approximate physical location

  Mitigations  : IPv6 Privacy Extensions (RFC 8981), NAT, VPN/Tor
  {RED}Residual risk{RESET}: VPN exit node becomes the new tracking point
""")
    pause()

    # -- TLS 1.2 SNI ---------------------------------------------------------
    hr("Protocol 4  |  TLS 1.2 -- SNI Cleartext  --  MEDIUM RISK")
    print(f"""
  TLS 1.2 Client Hello (captured by on-path observer):
    RecordType     : 0x16 (Handshake)
    HandshakeType  : 0x01 (ClientHello)
    {RED}SNI extension  : medicalportal.example.com{RESET}   <- plaintext!
    CipherSuites   : [TLS_RSA_WITH_AES_128_CBC_SHA, ...]  (cleartext -> downgrade attacks)
    SessionTicket  : <resumption ticket links this session to prior sessions>
""")
    warn("EXPOSED: target hostname before any encryption, cipher list for downgrade, session linkage")
    ok("Mitigation: TLS 1.3 removes legacy ciphers; Encrypted Client Hello (ECH) hides SNI")
    print(f"  {RED}Residual risk{RESET}: ECH deployment requires server + client + DNS provider support\n")
    pause()

    # -- SMTP headers --------------------------------------------------------
    hr("Protocol 5  |  SMTP Email Headers  --  MEDIUM RISK")
    smtp_hdr = (
        "Received: from [198.51.100.42] (unknown) by mail.example.com\r\n"
        "Subject: Re: Confidential -- Project Alpha\r\n"
        "From: alice@example.com\r\n"
        "To: bob@example.com\r\n"
    )
    warn("Email Received header (visible to all relay servers and final recipient):")
    for line in smtp_hdr.strip().split("\r\n"):
        print(f"    {RED}{line}{RESET}")
    print()
    warn("EXPOSED: sender's originating IP address, subject line (often cleartext even with TLS)")
    ok("Mitigations: SMTP STARTTLS/DANE (hop-by-hop), PGP/S-MIME (end-to-end content)")
    print(f"  {RED}Residual risk{RESET}: Received headers still expose routing path; subject unprotected in transit\n")


# ===========================================================================
# MODULE 4 -- Traffic Analysis Attacks
# ===========================================================================

_SITE_PROFILES = {
    "Netflix":       [1400, 1400, 1400, 1400, 200, 1400, 1400, 1400, 400, 1400],
    "Medical":       [300,   580,  120,   80,  40,  200,  300,  120, 300,  580],
    "Banking":       [250,   150, 1400,  300, 120,   80,  300,  150, 120,   80],
    "News":          [800,  1200,  400,  200, 600,  800, 1200,  400, 200,  600],
    "Social media":  [200,   600, 1400,  100,  50,  200,  600, 1400, 100,   50],
}


def _gen_flow(site: str, n: int = 15) -> list:
    base = _SITE_PROFILES[site]
    return [random.choice(base) + random.randint(-30, 30) for _ in range(n)]


def _features(flow: list) -> list:
    mean  = statistics.mean(flow)
    stdev = statistics.stdev(flow) if len(flow) > 1 else 0
    mx    = max(flow)
    # Use mean-normalised total and large-packet ratio instead of raw total
    # so that flow length differences don't dominate the cosine score.
    total_norm   = sum(flow) / (len(flow) * 1400)   # 0..1 scale
    large_ratio  = sum(1 for p in flow if p > 800) / len(flow)
    return [mean / 1400, stdev / 700, mx / 1400, total_norm, large_ratio]


def _euclidean(a: list, b: list) -> float:
    """Euclidean distance; convert to similarity with 1/(1+d)."""
    d = sum((x - y) ** 2 for x, y in zip(a, b)) ** 0.5
    return 1.0 / (1.0 + d)


def demo_traffic_analysis():
    hr("MODULE 4 -- Traffic Analysis Attacks")
    print(f"""
  {BOLD}Privacy goals{RESET}  : Traffic-Flow Confidentiality * Unobservability
  {BOLD}Adversary{RESET}      : Traffic Analyst -- passive, no decryption, statistical inference
  {BOLD}Key insight{RESET}    : Even perfect encryption cannot prevent traffic analysis.
                   Flow patterns (size, timing, volume) reveal behaviour.
""")
    pause()

    # -- Build reference fingerprint DB --------------------------------------
    hr("Step 1  |  Build Fingerprint Database (training phase)")
    print("  Simulating 10 training flows per site (all captured as encrypted HTTPS)...\n")

    ref_features = {}
    for site, _ in _SITE_PROFILES.items():
        flows = [_gen_flow(site) for _ in range(10)]
        combined = [p for f in flows for p in f]
        feats = _features(combined)
        ref_features[site] = feats
        print(f"  {BOLD}{site:<16}{RESET}  "
              f"mean={feats[0]:6.0f}B  stdev={feats[1]:5.0f}B  "
              f"max={feats[2]}B  total={feats[3]}B")

    print()
    info("Database built from encrypted traffic -- zero bytes of content decrypted.")
    pause()

    # -- Classify unknown flows -----------------------------------------------
    hr("Step 2  |  Website Fingerprinting -- classifying unknown flows")
    print("  Simulating 6 'unknown' encrypted flows from a Tor user...\n")

    test_cases = [
        ("Netflix",      _gen_flow("Netflix")),
        ("Medical",      _gen_flow("Medical")),
        ("Banking",      _gen_flow("Banking")),
        ("Netflix",      _gen_flow("Netflix")),
        ("Social media", _gen_flow("Social media")),
        ("News",         _gen_flow("News")),
    ]

    correct = 0
    for true_label, flow in test_cases:
        fv = _features(flow)
        scores = {site: _euclidean(fv, rv) for site, rv in ref_features.items()}
        predicted = max(scores, key=scores.get)
        hit = predicted == true_label
        correct += hit
        mark = f"{GREEN}ok{RESET}" if hit else f"{RED}FAIL{RESET}"
        conf = scores[predicted] * 100
        print(f"  {mark}  True: {true_label:<16}  Predicted: {predicted:<16}  "
              f"confidence={conf:.1f}%")

    acc = correct / len(test_cases) * 100
    print()
    info(f"Demo accuracy: {correct}/{len(test_cases)} = {acc:.0f}%  "
         f"(real attacks: >95% with deep learning, Wang et al. 2014)")
    pause()

    # -- Traffic padding defence ----------------------------------------------
    hr("Step 3  |  Defence -- Traffic Padding vs. Classifier")
    print("  Applying constant-size padding to all packets (pad to 1400B)...\n")

    padded_cases = [
        (label, [1400] * len(flow))
        for label, flow in test_cases
    ]

    correct_padded = 0
    for true_label, flow in padded_cases:
        fv = _features(flow)
        scores = {site: _euclidean(fv, rv) for site, rv in ref_features.items()}
        predicted = max(scores, key=scores.get)
        hit = predicted == true_label
        correct_padded += hit
        mark = f"{GREEN}ok{RESET}" if hit else f"{RED}FAIL{RESET}"
        conf = scores[predicted] * 100
        print(f"  {mark}  True: {true_label:<16}  Predicted: {predicted:<16}  "
              f"confidence={conf:.1f}%")

    acc_padded = correct_padded / len(padded_cases) * 100
    print()
    ok(f"Padded accuracy: {correct_padded}/{len(padded_cases)} = {acc_padded:.0f}%  "
       f"-- padding degrades size-based classifier.")
    warn("Timing patterns survive padding -- deep-learning classifiers remain partially effective.")
    pause()

    # -- Keystroke timing demo ------------------------------------------------
    hr("Step 4  |  Keystroke Timing Attack on SSH (HIGH severity)")
    print("""
  In SSH interactive mode, each keystroke = one IP packet (52 bytes).
  An eavesdropper measures inter-packet timing to statistically recover what is typed.
""")
    word = "password"
    print(f"  User types: \"{word}\"\n")
    timings = []
    for ch in word:
        t_ms = random.randint(60, 350)
        timings.append(t_ms)
        print(f"    '{ch}'  inter-key={t_ms}ms  pkt_size=52B")

    print()
    warn(f"Captured timing sequence: {timings}")
    info("Statistical models trained on common passwords can recover typed words from timing alone.")
    ok("Mitigation: SSH keystroke padding (OpenSSH 9.5+, RFC 4251 §9), jitter injection")

    # -- Consolidated risk matrix ---------------------------------------------
    hr("Consolidated Residual Risk Matrix")
    matrix = [
        ("Metadata (SNI, DNS)",          "ECH, DoH/DoT",           "MED",  "Adoption lag; DNS centralisation"),
        ("Payload interception",          "TLS 1.3, Signal",        "LOW",  "Endpoint is now the weak link"),
        ("Traffic fingerprinting",        "Padding, Tor, QUIC",     "MED",  "Bandwidth & latency costs"),
        ("Global flow correlation",       "Mixnets, guard nodes",   "HIGH", "No practical full defence at scale"),
        ("Protocol disclosure (BGP,SMTP)","RPKI, STARTTLS",         "MED",  "Partial deployment; legacy compat."),
        ("Endpoint compromise",           "Device security",        "HIGH", "Outside network-layer scope"),
        ("Regulatory compulsion",         "Jurisdiction, policy",   "HIGH", "Technical solutions insufficient"),
    ]
    risk_color = {"HIGH": RED, "MED": YELLOW, "LOW": GREEN}
    col_w = [30, 25, 6, 35]

    def row_str(cells):
        return "  " + "  ".join(c.ljust(w) for c, w in zip(cells, col_w))

    print(row_str(["Threat Area", "Mitigated By", "Risk", "Key Trade-off"]))
    print("  " + "-" * 102)
    for area, mit, risk, tradeoff in matrix:
        c = risk_color.get(risk, "")
        print("  " + "  ".join([
            area.ljust(col_w[0]),
            mit.ljust(col_w[1]),
            f"{c}{risk}{RESET}".ljust(col_w[2] + len(c) + len(RESET)),
            tradeoff,
        ]))
    print()


# ===========================================================================
# MAIN MENU
# ===========================================================================

MODULES = [
    ("1", "Metadata Leakage in Encrypted Traffic",         demo_metadata_leakage),
    ("2", "Secure Messaging  (Signal / Double Ratchet)",   demo_secure_messaging),
    ("3", "Privacy Weaknesses in Network Protocols",       demo_protocol_weaknesses),
    ("4", "Traffic Analysis Attacks",                      demo_traffic_analysis),
]


def main():
    print(BANNER)
    print("  This demo illustrates four privacy threat categories from the report,")
    print("  each covering: privacy goals * adversary model * mechanisms * residual risks.\n")
    print("  Framework: CIA Triad extended, OSI X.800, Threat Modeling (CSC 4227/6227)\n")

    while True:
        print(f"\n  {BOLD}+- Select a module ----------------------------------------------+{RESET}")
        for key, title, _ in MODULES:
            print(f"  |  [{key}] {title:<60}|")
        print(f"  |  [a] Run ALL modules in sequence"
              f"{'':31}|")
        print(f"  |  [q] Quit"
              f"{'':52}|")
        print(f"  {BOLD}+----------------------------------------------------------------+{RESET}")

        choice = input(f"\n  {BOLD}>{RESET} ").strip().lower()

        if choice == "q":
            print("\n  Goodbye.\n")
            break
        elif choice == "a":
            for _, _, fn in MODULES:
                fn()
                print()
        else:
            matched = next((fn for k, _, fn in MODULES if k == choice), None)
            if matched:
                matched()
            else:
                print("  Invalid choice. Enter 1-4, a, or q.")


if __name__ == "__main__":
    _setup_console()
    main()
