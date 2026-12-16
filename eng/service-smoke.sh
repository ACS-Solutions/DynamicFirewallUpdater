#!/usr/bin/env bash
# Smoke test of "install" as a systemd user unit (#19), for a throwaway machine such as a CI runner: it installs,
# kills and uninstalls a unit in the current user's systemd user manager. Needs a running user manager
# (on a GitHub runner: sudo loginctl enable-linger "$USER", then XDG_RUNTIME_DIR=/run/user/$(id -u)).
#
# The configuration names a tenant that doesn't exist, so every check fails to sign in. That's enough: it shows the
# service running its checks, logging the failure, and staying up.
set -euo pipefail

name=dfu-smoke
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
bin="$work/bin/DynamicFirewallUpdater"
unit="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$name.service"
tenant="$(cat /proc/sys/kernel/random/uuid)"

step() { echo; echo "== $*"; }
fail() { echo "FAILED: $*" >&2; systemctl --user status "$name" --no-pager || true; journalctl --user -u "$name" -n 50 --no-pager || true; exit 1; }
main_pid() { systemctl --user show "$name" --property=MainPID --value; }
restarts() { systemctl --user show "$name" --property=NRestarts --value; }
logged() { journalctl --user -u "$name" --no-pager -o cat | grep -q "$1"; }

step "Publish"
dotnet publish "$root/DynamicFirewallUpdater/DynamicFirewallUpdater.csproj" --configuration Release \
	--runtime linux-x64 --self-contained false --output "$work/bin" --verbosity quiet

mkdir "$work/config"
settings="$work/config/appsettings.$(hostname).json"
cat > "$settings" <<JSON
{ "Azure": { "Directories": [ { "Id": "$tenant",
  "ServicePrincipal": { "Id": "22222222-2222-2222-2222-222222222222", "Secret": "not-a-real-secret" },
  "Subscriptions": [ { "Id": "33333333-3333-3333-3333-333333333333",
    "ResourceGroups": [ { "Name": "rg", "SqlServers": [ "smoke" ] } ] } ] } ] } }
JSON
chmod 644 "$settings"
cp "$settings" "$settings.good"

step "install"
"$bin" install --name "$name" --config "$work/config" < /dev/null | tee "$work/install.txt" || fail "install exited $?"
[[ -f "$unit" ]] || fail "no unit file at $unit"
grep -q '^Type=notify$' "$unit" || fail "unit isn't Type=notify"
grep -q 'other users can read it' "$work/install.txt" || fail "no warning about the readable secret"
systemctl --user is-active --quiet "$name" || fail "not active after install"

step "the first check runs, fails to sign in, and is logged"
for _ in $(seq 1 30); do logged "Directory $tenant:" && break; sleep 1; done
logged "Directory $tenant:" || fail "no failed check logged for the directory"
journalctl --user -u "$name" --no-pager -o cat | grep "Directory $tenant:" | head -1
systemctl --user is-active --quiet "$name" || fail "stopped after a failed check"

step "status"
"$bin" status --name "$name" | tee "$work/status.txt"
grep -q 'ActiveState: active' "$work/status.txt" || fail "status doesn't say active"

step "install again (idempotent)"
"$bin" install --name "$name" --config "$work/config" < /dev/null || fail "second install exited $?"
[[ "$(systemctl --user list-unit-files "$name.service" --no-legend | wc -l)" == 1 ]] || fail "more than one unit"

step "kill -9: restarts after about 15 s"
before="$(main_pid)"
kill -9 "$before"
sleep 22
systemctl --user is-active --quiet "$name" || fail "not active again after a crash"
after="$(main_pid)"
[[ "$after" != "$before" && "$after" != 0 ]] || fail "same or no process after a crash ($before, $after)"
(( $(restarts) >= 1 )) || fail "NRestarts didn't count the restart"
echo "restarted: $before -> $after"

step "configuration error: fails and stays failed (RestartPreventExitStatus=2)"
echo '{}' > "$settings"
systemctl --user restart "$name" && fail "restart with a broken configuration succeeded"
count="$(restarts)"
sleep 20
[[ "$(systemctl --user is-active "$name" || true)" == failed ]] || fail "not failed with a broken configuration"
[[ "$(restarts)" == "$count" ]] || fail "restarted a configuration error ($count -> $(restarts))"
[[ "$(systemctl --user show "$name" --property=ExecMainStatus --value)" == 2 ]] || fail "exit status wasn't 2"

step "install refuses an invalid Serilog section (HybridConnectionClientProxy#34)"
good="$(cat "$settings.good")"
echo "{ \"Serilog\": { \"WriteTo\": [ {}, {}, { \"Args\": { \"path\": \"/tmp/x-.log\" } } ] }, ${good#\{}" > "$settings"
if "$bin" install --name "$name" --config "$work/config" < /dev/null > "$work/serilog.txt" 2>&1; then fail "install accepted an invalid Serilog section"; else code=$?; fi
cat "$work/serilog.txt"
[[ "$code" == 2 ]] || fail "install with an invalid Serilog section exited $code, not 2"
grep -q 'Serilog:WriteTo:File' "$work/serilog.txt" || fail "install didn't say to use the named form"
echo '{}' > "$settings"

step "install refuses a configuration that can't start"
if "$bin" install --name "$name" --config "$work/config" < /dev/null; then fail "install accepted an empty configuration"; else code=$?; fi
[[ "$code" == 2 ]] || fail "install with a broken configuration exited $code, not 2"

step "uninstall"
"$bin" uninstall --name "$name" || fail "uninstall exited $?"
[[ ! -f "$unit" ]] || fail "unit file still there"
"$bin" status --name "$name" | grep -q 'not installed' || fail "status doesn't say not installed"
"$bin" uninstall --name "$name" || fail "second uninstall exited $?"

rm -rf "$work"
echo
echo "Service smoke test passed."
