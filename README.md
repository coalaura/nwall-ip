# nwall_ip

Companion tool for [coalaura/nwall](https://github.com/coalaura/nwall): nwall hard-closes matching requests (logged as status `444`); nwall_ip scans the Nginx access logs in `/var/log/nginx`, scores client IPs by their rejected requests and requested paths and blocks repeat offenders on ports 80/443 at the firewall level via ipset and iptables. State is persisted between runs so only new log lines are counted.

## Usage

```
nwall_ip          # scan logs and apply firewall rules
nwall_ip remove   # remove all nwall firewall rules and sets
```

Run it from a directory containing `config.yml` (see `example.config.yml`).

To run every 20 minutes, add this to root's crontab (`crontab -e`):

```cron
*/20 * * * * flock -n /run/lock/nwall_ip.lock sh -c '/opt/nwall_ip/nwall_ip 2>&1 | systemd-cat -t nwall_ip'
```

`flock -n` skips a run if the previous one is still running. Output and errors go to the systemd journal under the `nwall_ip` identifier, using the server's existing journal rotation and retention settings. Existing blocks and tarpits remain active between runs.

View the logs with:

```sh
journalctl -t nwall_ip
```

## Configuration

```yaml
whitelist:
  ips:                 # never blocked
    - 1.2.3.4
  urls:                # fetched each run; lists of IPs
    - https://api.example.com/ips

access_log:
  format: ...          # optional; defaults to Nginx's combined format.
                       # must contain $remote_addr, $time_local, $request, $status

path_rules:            # score points per matching request path
  - match: contains    # startswith | endswith | contains
    pattern: /wp-
    score: 4

block_score: 10        # optional; score an IP needs before it gets blocked
block_action: drop     # optional; drop (default) or tarpit
```

With `block_action: tarpit`, blocked TCP traffic on ports 80/443 uses the xtables-addons `TARPIT` target for IPv4 and IPv6; UDP is still dropped. Install the xtables-addons userspace extension and a matching `xt_TARPIT` kernel module on the host. Startup verifies TARPIT and `CT --notrack` support for both families before scanning logs or updating saved state, and fails with an error if unavailable. The default `drop` action does not require or check TARPIT support.

Tarpit mode disables connection tracking for matching incoming TCP traffic and outgoing replies to avoid allocating per-connection state. Switching back to `drop` or running `nwall_ip remove` removes these additional raw-table rules. Existing conntrack entries are not purged.

## Scoring

- Each request matching a path rule adds its score.
- Each `444` response (an nwall drop) adds 1.
- IPs reaching the configured `block_score` (default 10) that are not whitelisted get blocked.

## State

Results are written to `nwall_ip.log` next to the executable (header with timestamp, cursor and total score, followed by per-IP entries). Delete the file to rescan everything from scratch.
