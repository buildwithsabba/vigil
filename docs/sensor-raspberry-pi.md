# Run the deception sensor on a Raspberry Pi

The deception sensor is a small honeypot: it listens on decoy ports,
records who connects, and alerts you when a planted canary credential
is used. A Raspberry Pi is a good always-on home for it. This guide
covers install, running it safely as a service, where to place it on
your network, and confirming an alert end to end.

## What you need

- A Raspberry Pi (any model with Ethernet or Wi-Fi) running Raspberry
  Pi OS
- Python 3.10 or newer (`python3 --version`)
- The Pi on the same LAN segment you want to watch

## Install

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git

git clone https://github.com/buildwithsabba/vigil.git
cd vigil
python3 -m venv .venv
.venv/bin/pip install -e .
```

Check the sensor command is available:

```bash
.venv/bin/vigil sensor --help
```

## Run it as a service (unprivileged)

Ports below 1024 (such as 80) normally need root. Instead of running
the sensor as root, grant the Python binary the single capability it
needs to bind low ports:

```bash
sudo setcap 'cap_net_bind_service=+ep' $(readlink -f .venv/bin/python)
```

Create a dedicated user and a systemd unit:

```bash
sudo useradd --system --home /opt/vigil --shell /usr/sbin/nologin vigil
sudo cp -r ~/vigil /opt/vigil
sudo chown -R vigil:vigil /opt/vigil
```

`/etc/systemd/system/vigil-sensor.service`:

```ini
[Unit]
Description=Vigil deception sensor
After=network-online.target
Wants=network-online.target

[Service]
User=vigil
WorkingDirectory=/opt/vigil
ExecStart=/opt/vigil/.venv/bin/vigil sensor run
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Enable and start it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now vigil-sensor
sudo systemctl status vigil-sensor
journalctl -u vigil-sensor -f
```

> Note: re-run the `setcap` command after upgrading Python, as the
> capability is attached to the interpreter binary.

## Where to place it on the network

- Put the Pi on the LAN segment you want to watch, with a static IP
  or a DHCP reservation so its address does not change.
- The sensor should look like an ordinary, slightly forgotten device:
  give it a plain hostname and do not expose it to the internet.
  Never port-forward the decoy ports from your router.
- Keep the Pi's real services (SSH, etc.) on non-standard ports or
  behind your firewall rules, so only the decoys are easy to find.
- If you use VLANs, one sensor per segment you care about is better
  than one sensor that can see everything.

## Confirm it works: mint a canary and trigger an alert

1. Mint a canary credential and plant it somewhere plausible, for
   example in a file or config an intruder might read first. Follow
   the canary instructions in the main README.
2. From another machine on the same network, connect to a decoy port
   on the Pi (for example `curl http://<pi-address>/`) and, if the
   decoy asks for credentials, use the canary credential.
3. Watch the sensor log (`journalctl -u vigil-sensor -f`) and your
   configured alert channel. You should see the connection recorded
   and an alert raised for the canary use.
4. If nothing arrives, check the service is running, the Pi's
   firewall allows the decoy ports, and the alert channel settings
   are correct, then try again.

## Updating

```bash
cd /opt/vigil
sudo -u vigil git pull
sudo -u vigil .venv/bin/pip install -e .
sudo systemctl restart vigil-sensor
```
