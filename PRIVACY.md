# Privacy Policy — AdSinkDNS

**Effective date**: 2026-12-28

AdSinkDNS is a local-first, zero-telemetry DNS firewall and privacy shield for Windows and Android.

## Data Collection

- **No telemetry or analytics**: AdSinkDNS does not collect, sell, or transmit usage analytics, crash reports, device identifiers, or browsing history to the developer or any third party.
- **No online account or cloud server**: All configuration, filter lists, allowlists, query logs, and optional Admin Lock credentials are stored strictly on your local device.
- **Local LAN pairing & sync**: When you explicitly enable Wi-Fi LAN Sync, configuration snapshots are transferred directly between your paired devices over your local network using end-to-end authenticated encryption (`Ed25519` / `X25519` / `ChaCha20-Poly1305`) with no external relay server.

## Network Connections Made by AdSinkDNS

AdSinkDNS only initiates outbound network connections for the following user-visible functions:

1. **Upstream DNS resolution**: Allowed (non-blocked) DNS queries are forwarded to your configured upstream DNS resolver so websites and applications can load normally. Blocked domains are answered locally (`0.0.0.0` / `::` / `NXDOMAIN`) and are never forwarded upstream.
2. **Filter list updates**: Public community blocklists enabled in *Filter Lists* (and any custom HTTPS list URLs you add) are downloaded directly over HTTPS from their upstream maintainers when you refresh lists.
3. **Optional update checks**: When you check for updates, AdSinkDNS queries the public release metadata on Codeberg/GitHub to compare version numbers.

## Contact

For privacy or security questions, open an issue at [https://codeberg.org/gilnett/adsinkdns](https://codeberg.org/gilnett/adsinkdns) or see [SECURITY.md](SECURITY.md).
