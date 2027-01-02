# Run the deception sensor on a Raspberry Pi

The deception sensor is a small honeypot: it runs a single HTTP decoy
server, records who connects, and alerts you when a planted canary token
is used. A Raspberry Pi is a good always-on home for it. This guide
covers install, running it safely as a service, where to place it on
your network, and confirming an alert end to end.

## What you need

- A Raspberry Pi running 64-bit Raspberry Pi OS
- Python 3.11 or newer (`python3 --version`)
- The Pi on the same LAN segment you want to watch

## Install

Create the virtualenv directly in `/opt/vigil`, where the service will
run from. Do not create it in your home directory and copy it over: a
copied virtualenv still points at the original path, which the service
user cannot access.

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git

sudo useradd --system --home /opt/vigil --shell /usr/sbin/nologin vigil
sudo mkdir -p /opt/vigil
sudo chown vigil:vigil /opt/vigil

sudo -u vigil git clone https://github.com/buildwithsabba/vigil.git /opt/vigil/src
sudo -u vigil python3 -m venv /opt/vigil/.venv
sudo -u vigil /opt/vigil/.venv/bin/pip install /opt/vigil/src
```

Check the sensor command is available:

```bash
/opt/vigil/.venv/bin/vigil sensor --help
```

## Configure

Create the config as the `vigil` user, so the service can read it and
write its state next to it:

```bash
cd /opt/vigil
sudo -u vigil .venv/bin/vigil init
sudo -u vigil nano vigil.yaml
```

Set up at least one alert channel, otherwise a canary trip only lands
in the local report. The quickest is Telegram:

```bash
cd /opt/vigil
sudo -u vigil .venv/bin/vigil telegram-setup -c vigil.yaml
```

Follow the prompts (create a bot with @BotFather, open the one-time
link). Email alerts are also possible: fill in the `smtp_host`,
`email_from` and `email_to` fields under `notify:` in `vigil.yaml`.
See the Telegram and configuration sections of the main README for
details.

## Run it as a service (unprivileged)

The sensor defaults to `127.0.0.1:8080`, which nothing else on your
network can reach. To act as a decoy it needs to listen on all
interfaces on port 80, so the unit below passes
`--host 0.0.0.0 --port 80`. Ports below 1024 normally need root;
instead of running as root or using `setcap`, the unit grants the
service the single `CAP_NET_BIND_SERVICE` capability through systemd.

Create `/etc/systemd/system/vigil-sensor.service`:

```ini
[Unit]
Description=Vigil deception sensor
After=network-online.target
Wants=network-online.target

[Service]
User=vigil
WorkingDirectory=/opt/vigil
ExecStart=/opt/vigil/.venv/bin/vigil sensor run --host 0.0.0.0 --port 80
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=/opt/vigil
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`ProtectSystem=strict` makes the filesystem read-only for the service,
so `ReadWritePaths=/opt/vigil` is needed for Vigil to write its state,
reports and audit log.

Enable and start it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vigil-sensor
sudo systemctl status vigil-sensor
journalctl -u vigil-sensor -f
```

## Where to place it on the network

- Put the Pi on the LAN segment you want to watch, with a static IP
  or a DHCP reservation so its address does not change.
- The sensor should look like an ordinary, slightly forgotten device:
  give it a plain hostname and do not expose it to the internet.
  Never port-forward the decoy server from your router.
- Keep the Pi's real services (SSH, etc.) on non-standard ports or
  behind your firewall rules, so only the decoy is easy to find.
- If you use VLANs, one sensor per segment you care about is better
  than one sensor that can see everything.

## Confirm it works: mint a canary and trigger an alert

1. Mint a canary token:

   ```bash
   cd /opt/vigil
   sudo -u vigil .venv/bin/vigil sensor canary mint pi-test
   ```

   This prints a token and a URL path like `/canary/<token>`. Plant
   the token somewhere only an intruder would look, for example in a
   fake credentials file or a decoy config.

2. Restart the service. Canary tokens are loaded at startup, so a
   token minted while the sensor is running is not recognised until
   it restarts:

   ```bash
   sudo systemctl restart vigil-sensor
   ```

3. From another machine on the same network, use the token:

   ```bash
   curl http://<pi-address>/canary/<token>
   ```

   A 404 response is expected; the decoy gives nothing away.

4. Watch the sensor log (`journalctl -u vigil-sensor -f`) and your
   configured alert channel. You should see a CRITICAL
   "canary triggered" alert. The finding is also listed by:

   ```bash
   cd /opt/vigil
   sudo -u vigil .venv/bin/vigil findings
   ```

5. If nothing arrives, check the service is running
   (`sudo systemctl status vigil-sensor`), the Pi's firewall allows
   port 80 from your LAN, and the alert channel settings are correct,
   then try again.

## Updating

```bash
cd /opt/vigil/src
sudo -u vigil git pull
sudo -u vigil /opt/vigil/.venv/bin/pip install /opt/vigil/src
sudo systemctl restart vigil-sensor
```
