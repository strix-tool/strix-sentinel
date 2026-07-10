# Using Strix Sentinel

## Windows (GUI)

Launch `run_sentinel.bat`. Use the left sidebar to switch between the five sections.
For **Logins**, start the app as Administrator (right-click → *Run as administrator*).

## Linux (CLI)

```bash
sentinel all                 # run every one-shot check once
sentinel startup             # audit autostart/systemd/cron vs your baseline
sentinel startup --approve   # save the current set as the trusted baseline
sentinel procwatch           # live: print processes as they start (Ctrl+C to stop)
sentinel devices             # which apps hold the mic/camera open right now
sudo sentinel logins         # recent logins & failures (needs root for system logs)
sentinel network             # scan the local /24 and flag unknown MAC addresses
sentinel network --approve   # trust the currently-seen devices
```

### Recommended workflow

1. On a known-good system, set your baselines once:
   ```bash
   sentinel startup --approve
   sentinel network --approve
   ```
2. Later, run `sentinel all` (or individual checks) periodically. Anything **NEW** since
   your baseline is highlighted.

### Automating

Because it's a plain CLI with meaningful exit codes, you can run it from `cron`, a
`systemd` timer, or over SSH and capture the output. It writes nothing outside
`~/.config/SentinelMonitor`.
