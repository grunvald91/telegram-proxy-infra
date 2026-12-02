"""Measure the address a proxied HTTPS destination sees, with verified TLS."""
import argparse
import http.client
import ipaddress
import re
import socket
import ssl
import sys

from mnebydns_reliability_monitor import dot_query

HOSTS = ("chatgpt.com", "claude.ai", "grok.com")


def observed_exit(host, ingress):
    with socket.create_connection((ingress, 443), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall((f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                         "Cache-Control: no-cache\r\nConnection: close\r\n\r\n").encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status != 200:
                    raise ValueError(f"http_{response.status}")
                body = response.read(4097)
    if len(body) > 4096:
        raise ValueError("unexpected_body")
    fields = [line.partition("=") for line in body.decode("ascii").splitlines()]
    names = [value for key, _, value in fields if key == "h"]
    addresses = [value for key, _, value in fields if key == "ip"]
    countries = [value for key, _, value in fields if key == "loc"]
    if names != [host] or len(addresses) != 1 or len(countries) != 1 or not re.fullmatch("[A-Z]{2}", countries[0]):
        raise ValueError("invalid_trace")
    return ipaddress.ip_address(addresses[0]), countries[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ingress", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--exit-ip", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--country", required=True)
    parser.add_argument("--resolver-ip", type=ipaddress.IPv4Address)
    parser.add_argument("--resolver-sni")
    args = parser.parse_args()
    if bool(args.resolver_ip) != bool(args.resolver_sni):
        parser.error("supply both DoT endpoint arguments")
    scope = "dns_and_https" if args.resolver_ip else "https_only"
    matched = 0
    failed = False
    for host in HOSTS:
        try:
            if args.resolver_ip:
                answer = dot_query(str(args.resolver_ip), args.resolver_sni, host, 1)
                if answer.rcode or set(answer.addresses) != {str(args.ingress)}:
                    print(f"{scope} {host} dns_route_mismatch")
                    failed = True
                    continue
            address, country = observed_exit(host, str(args.ingress))
            if address != args.exit_ip or country != args.country:
                print(f"{scope} {host} ip_match={address == args.exit_ip} country={country}")
                print(f"{scope} {host} exit_mismatch")
                failed = True
                continue
            matched += 1
            print(f"{scope} {host} exit_match country={country}")
        except (ValueError, OSError, http.client.HTTPException) as exc:
            print(f"{scope} {host} unverified {type(exc).__name__}")
    return int(failed or matched == 0)


if __name__ == "__main__":
    sys.exit(main())
