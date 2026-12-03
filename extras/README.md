# Optional selective SOCKS5 route

[Русская версия](README.ru.md)

This example routes three Antigravity API domains through an upstream SOCKS5 proxy on a VPS. It requires a working VPN-only dnsmasq resolver and Nginx with the stream SSL preread module. The proxy must be yours or one you are authorized to use. Availability still depends on Google's evaluation of that particular egress and account.

1. Assign an unused private address from your VPN subnet to the VPS's WireGuard interface. The example uses `10.77.0.254`. The HTTPS relay should listen only on that private address.
2. Save the private configuration below outside the repository. Replace the documentation address and placeholder credentials. Restrict its file permissions to the user running the bridge.
3. Run `python3 extras/socks5_bridge.py /path/to/private-config.json` on the VPS. For persistent use, run it as an unprivileged service. It listens on the three local-only ports in the configuration.
4. Merge [nginx-stream.example](nginx-stream.example) into the existing Nginx stream configuration and [dnsmasq.example](dnsmasq.example) into the VPN-only resolver. Set the Nginx `allow` address to your client's WireGuard IP. Validate both configurations before reloading. The client must use that VPN DNS resolver.

```json
{
      "proxy_host": "203.0.113.20",
      "proxy_port": 1080,
      "username": "YOUR_USER",
      "password": "YOUR_PASSWORD",
      "listen_ports": {
        "cloudcode-pa.googleapis.com": 10441,
        "daily-cloudcode-pa.googleapis.com": 10442,
        "aicode.googleapis.com": 10444
      }
}
```

Test DNS and TLS first, then send a request from the model with your normal account. A TLS handshake alone only confirms connectivity. The application retains its TLS session with Google. The SOCKS5 username and password are sent without transport encryption between your VPS and the upstream proxy in this example.
