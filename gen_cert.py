"""Generate a self-signed cert/key pair for local/LAN TLS testing.

Needs the `cryptography` package (see requirements.txt). For a public
VPS, prefer a real certificate (e.g. Let's Encrypt / your CA) and pass
it to relay.py with --cert/--key instead.

Usage:  python gen_cert.py [--host 127.0.0.1] [--out-dir .] [--days 825]
Produces relay.crt / relay.key. Pin relay.crt on clients with --ca-cert.
"""
import argparse
import datetime
import ipaddress
import os


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1", help="SAN host/IP (repeatable)")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--days", type=int, default=825)
    ap.add_argument("--extra-host", action="append", default=[])
    args = ap.parse_args()
    hosts = [args.host] + args.extra_host

    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])])
    san = []
    for h in hosts:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            san.append(x509.DNSName(h))
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc)
                         + datetime.timedelta(days=args.days))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .sign(key, hashes.SHA256())
    )
    crt_path = os.path.join(args.out_dir, "relay.crt")
    key_path = os.path.join(args.out_dir, "relay.key")
    with open(crt_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    print(f"wrote {crt_path} and {key_path} for hosts: {', '.join(hosts)}")
    print("Clients: pin with --ca-cert relay.crt (or use it as their CA cert)")


if __name__ == "__main__":
    main()
