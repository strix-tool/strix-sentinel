# Installing Strix Sentinel on Linux

## Quick install (.deb)

```bash
sudo apt install ./strix-sentinel_1.0.0_all.deb   # from Releases
sentinel all
```

Depends on `python3` and `iproute2`; `iputils-ping`, `systemd`, and `cron` are
recommended for full coverage of the checks.

## From source

```bash
git clone https://github.com/strix-tool/strix-sentinel
cd strix-sentinel
sudo ./linux/install.sh          # system-wide
./linux/install.sh --user        # per-user (add ~/.local/bin to PATH)
# or run directly:
python3 sentinel_linux.py all
```

## Permissions

- Most checks run as a normal user.
- **Login audit** reads system logs (`journalctl`/`/var/log/auth.log`), which usually
  needs root: `sudo sentinel logins`.
- The **network guard** sends ICMP pings to your local subnet; no root needed on most
  systems.

## Verify the download

```bash
sha256sum -c SHA256SUMS
```
