# Home router config

Turns a Linux box with a LAN NIC and an internet uplink (LTE/USB modem, or
any other WAN interface) into a home router with per-device selective VPN.
This is a template based on a real deployment — copy `router.env.example` to
`/etc/router/router.env`, fill in your own interface names/subnet, and adjust
the VPN placeholders before installing (see "Configure" below).

- WAN: any uplink interface (LTE/USB modem, PPPoE, etc.) - name goes in
  `router.env` as `WAN_IF`.
- LAN: your LAN NIC, address goes in `router.env` as `LAN_IF`/`LAN_IP`.
- DHCP/DNS: `dnsmasq`.
- Firewall/NAT/TProxy: `nftables`.
- Selective VPN: `xray-router`.
- Mesh Wi-Fi stays in AP mode behind the LAN interface.

## Layout

- `router.env.example` - site-specific settings (interfaces, subnet, DHCP
  range); copy to `/etc/router/router.env` and edit before installing.
- `configs/xray/router.json` - credential-free bootstrap/routing config; the
  active outbound is overlaid from subscription state.
- `configs/dnsmasq/router.conf.tmpl` - LAN DHCP and DNS (rendered at install time).
- `configs/nftables/router-vars.nft.tmpl` - shared nftables variables (rendered at install time).
- `configs/nftables/selective-vpn.nft` - normal firewall/NAT/TProxy mode.
- `configs/nftables/simple-nat.nft` - emergency mode without transparent VPN.
- `configs/sysctl/99-router.conf.tmpl` - forwarding and IPv6 LAN settings (rendered at install time).
- `systemd/` - service units.
- `scripts/` - install, backup, status, rollback helpers.
- `web/` - LAN UI: HTTP entrypoint, state/lease helpers, and VPN-profile model.

The admin UI can import VLESS+XHTTP and NaiveProxy nodes from an HTTPS subscription.  It
stores the subscription and selected node under `/etc/router`, so the choice
survives project updates.

## Useful commands

```bash
sudo router-status
sudo router-backup-configs
sudo router-restore-configs /root/router-backups/<backup>
sudo router-rollback-simple-nat
sudo router-restore-selective-vpn
```

`router-rollback-simple-nat` keeps LAN DHCP/DNS/NAT working but disables transparent VPN.

Discord domains are routed through VPN explicitly. Discord/WebRTC UDP from LAN clients on ports `3478-3481`, `19300-19350`, and `50000-65535` is also routed through VPN, because those flows may no longer expose a domain name to Xray.

## Configure

1. Find your interface names with `ip -br link`.
2. `sudo mkdir -p /etc/router && sudo cp router.env.example /etc/router/router.env`
   and edit it: `LAN_IF`, `WAN_IF`, `LAN_NET`, `LAN_IP`, DHCP range, LAN
   domain, and the NetworkManager connection names used for backups.
3. After installation, open `/admin`, add the HTTPS VPN subscription URL and
   select one of its VLESS/XHTTP or NaiveProxy nodes. The admin UI is the only
   supported source of VPN profiles for now.
4. `configs/dnsmasq/router.conf.tmpl` - uncomment and adjust the example
   `dhcp-host` lines for your own mesh AP/infrastructure devices, if any.

`scripts/install.sh` refuses to run until `/etc/router/router.env` exists and
its `LAN_IF`/`WAN_IF` interfaces are actually present on the machine.

## Install/update files

```bash
sudo ./scripts/install.sh
```

`install.sh` does not download or copy VPN programs from a user profile. Before
running it, install `xray`, `sing-box`, `gettext-base` (for `envsubst`), Xray
geo assets in `/usr/local/share/xray`, plus `/etc/router/router.env` as
described above. A bootstrap sing-box config is installed automatically and is
replaced when a Naive node is selected.

The install script renders the `.tmpl` configs and copies files into system
locations, then reloads systemd. It does not restart the router services
automatically.

Deploying to a remote router (`./install.sh <user@host>`, from the repo root)
requires `REMOTE_DIR` to be set in the environment to the path on the remote
host where this repo should live.

## License

MIT. See [LICENSE](LICENSE).
