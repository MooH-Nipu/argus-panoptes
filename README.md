# Argus Panoptes

Local Flask control panel for reviewing and closing SOC alarms from operator-managed whitelist rules.

## Requirements

- Python 3.9+
- HTTPS alarm platform origin using a private IP literal

## Setup

```bash
git clone https://github.com/MooH-Nipu/argus-panoptes.git
cd argus-panoptes
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip setuptools
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

Certificate verification is disabled in source because supported alarm platforms use internal self-signed certificates. Login targets remain restricted to private IP literals over HTTPS.

## Docker / LAN review

Copy the environment template:

```bash
cp .env.example .env
```

Set these container options before startup:

- `BIND_IP`: this server's trusted LAN address.
- `HOST_UID`: output of `id -u`.
- `HOST_GID`: output of `id -g`.

```bash
docker compose up -d --build
```

From another PC on the same trusted LAN, open `http://<BIND_IP>:<PORT>`. The Compose service starts in the background after the build.

Default Compose binding is `127.0.0.1`; LAN access requires an explicit `BIND_IP`. Avoid `0.0.0.0` unless exposing every interface is intentional.

Runtime configuration lives in the Compose `config_data` volume. Back it up with:

```bash
docker compose exec app tar -C /data -czf /tmp/argus-config.tgz .
docker compose cp app:/tmp/argus-config.tgz ./argus-config.tgz
```

## Safety model

- Browser keeps only opaque local session ID. Platform token stays in server memory.
- Platform origin follows validated login input dynamically; only private IPv4/IPv6 HTTPS targets are accepted. Hostnames are rejected to prevent DNS rebinding.
- Dry-run is default. It fetches, evaluates, and logs candidates without mutation.
- Live mode requires explicit checkbox and confirmation.
- Whitelist starts empty; operators add rules manually one by one through Rules UI.
- Automation rules can submit `False Positive` or `Exclusion`; rules without disposition default to `False Positive`.
- `Exclusion` uses the captured three-argument platform action payload and never enters suppress fallback.
- Protect rules override whitelist rules when both match.
- Close cap is mandatory: 1–500 alarms per cycle.
- Suppress fallback is disabled by default and verifies again before use.
- Docker binds only to configured `BIND_IP`. Keep that address on trusted LAN; never use public or guest-facing interface.

## Fast-poll clients

In Mission control, enter one exact client name per line under **Fast-poll client names** before Start. Matching ignores case and normalizes whitespace/dashes like existing client rules. Blank keeps the normal sweep schedule for every client.

Selected clients get extra checks about every 5 seconds while the worker is free. Other clients keep the configured sweep interval. Scans and mutations run serially: an in-progress scan or action can delay the next check. This is polling, not push realtime; every check still fetches all pages before filtering clients locally.

Selected clients also get take/verdict priority within each shift window. Current alarm finishes verification/audit first; the worker then re-fetches alarms and handles eligible selected clients before the remaining normal backlog. Active shift still runs before the previous-shift grace window. New alerts for other clients wait for their next normal sweep. A continuous selected-client backlog can consume the shared cap and defer normal clients.

Random action delays, whitelist/protect rules, ownership verification, audit and the close cap remain in effect. The cap applies to each sweep, including each fast pass, and is not reset by between-alarm rechecks. Each recheck still fetches every page. Dry-run predicts priority order without taking or verdicting alerts. Changes apply on the next Start.

## Distribution status

Trusted, isolated LANs only.

The local control panel supports HTTP. That exception does not cover the alarm platform: its connections must use HTTPS.

Keep the panel off guest Wi-Fi, the internet, and every other untrusted network.

## Tests and checks

Run checks from the repository root, with the virtual environment active.

Start with the unit suite:

```bash
python -m unittest discover -v
```

Check Python errors and lint violations:

```bash
ruff check . --select F,E9,BLE,RUF100
```

Scan application modules for security issues:

```bash
bandit -q *.py
```

Compile Python files to catch syntax errors outside the test imports:

```bash
python -m compileall -q .
```

Audit the pinned dependencies:

```bash
pip-audit -r requirements.txt
```

Validate Compose configuration before building or starting containers:

```bash
docker compose config
```

Edit direct dependency pins deliberately. Do not replace `requirements.txt` with `pip freeze` output.
