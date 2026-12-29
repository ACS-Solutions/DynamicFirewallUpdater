# Dynamic Firewall Updater

For a developer who connects to Azure SQL databases from a laptop or workstation whose public IP address keeps
changing: home, the office, a phone's hotspot. It keeps one firewall rule per machine, named
`<MACHINE> dynamic update`, on every Azure SQL server you list, set to the machine's current public address.

It runs as a service: a Windows service, or a systemd user unit on Linux. It checks every 2 minutes, and within
about 10 seconds of the network changing or the machine waking from sleep. Run with no options, it checks once and
exits.

## How it works

1. It finds the machine's public IPv4 address from [api.ipify.org](https://www.ipify.org/).
2. It checks for carrier-grade NAT (CGNAT, common on mobile networks), which can send one session's traffic from
   several addresses in a block. It pings its own public address with a short TTL: a home router owns that address
   and answers, while behind CGNAT the address is further away and the ping's TTL runs out first. If it finds CGNAT,
   the rule covers the whole block (a /24 by default). That's safe, because CGNAT allows no inbound connections.
3. For each SQL server in the configuration, it creates the rule, or updates it if the address has changed. It signs
   in to each Entra tenant ("directory") as an app registration, with a certificate or a client secret.

One server failing (no permission, deleted) doesn't stop the others. A failure is logged once as a warning, then
counted quietly while it lasts, and its recovery is logged once.

## Prerequisites

The [.NET 10 runtime](https://dotnet.microsoft.com/download/dotnet/10.0).

## Setup

`Setup-DynamicFirewallUpdater.ps1` does the whole setup in one interactive run. It's beside the published program, and
needs [PowerShell 7.4](https://learn.microsoft.com/powershell/scripting/install/installing-powershell) or later. Put
the program in place first (see [Deployment](#deployment)).

- **Windows**, in an elevated PowerShell 7:
  `& "C:\Program Files\ACS Solutions\DynamicFirewallUpdater\bin\Setup-DynamicFirewallUpdater.ps1"`
- **Linux**, as yourself: `pwsh ~/.local/lib/dynamicfirewallupdater/Setup-DynamicFirewallUpdater.ps1`

Add `-UseDeviceAuthentication` on a machine without a browser. You sign in as yourself, and choose tenants and SQL
servers from numbered lists. The script then:

1. makes a certificate for this machine, valid for a year. On Windows it's in the machine store and its private key
   can't be exported. On Linux it's a PEM file in the configuration folder that only you can read: file permissions
   are the only protection its key has;
2. registers an app for this machine in each tenant, `Dynamic Firewall Updater (<MACHINE>)`, with that certificate as its
   only credential;
3. grants the app the SQL Security Manager role on the servers you chose, and nothing else;
4. writes the [configuration](#configuration), after backing it up, and [installs the service](#running-as-a-service).

Your own sign-in is used only while the script runs. You need to be able to register apps in the tenant, and Owner, User
Access Administrator or Role Based Access Control Administrator on the servers. If you hold those through PIM, activate
them first. The script checks that you can assign roles before it creates anything.

**It writes to every tenant you choose.** Before running it against a client's tenant, have their agreement.

| To | Run the script |
|---|---|
| Add or remove servers or tenants | again, and change the selection |
| Renew the certificate | again: within 30 days of expiry it's renewed automatically, or at any time with `-RenewCertificate` |
| Remove everything it made | with `-Remove`, or `-Remove -Tenant <id or domain>` for one tenant |

A tenant that's already configured with another app or a client secret is left alone, and not signed in to, unless you
choose it. The script then asks before switching it to this machine's own app. Servers reached through Azure Lighthouse
are listed and skipped: sign in to their own tenant instead. `Get-Help .\Setup-DynamicFirewallUpdater.ps1 -Full` has the
other options.

The service warns in its log, at start and daily, when a certificate has 30 days or less left.

### By hand

In each tenant that holds servers you need:

1. **Register an app** in the [Entra admin centre](https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/RegisteredApps).
2. **Give it a credential**, under Certificates & secrets. Use a certificate rather than a client secret, and a
   separate one for each machine:
   - **Windows**, in an elevated PowerShell. Upload `dfu.cer`; `install` lets the service use the key:

     ```powershell
     $cert = New-SelfSignedCertificate -Subject "CN=Dynamic Firewall Updater" -CertStoreLocation Cert:\LocalMachine\My `
         -KeyExportPolicy NonExportable -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(1)
     Export-Certificate -Cert $cert -FilePath dfu.cer
     $cert.Thumbprint    # CertificateThumbprint in the configuration
     ```
   - **Linux.** Upload `cert.pem`, and name `dfu.pem` as `CertificatePath`:

     ```sh
     (umask 077 && openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=Dynamic Firewall Updater" -keyout key.pem -out cert.pem && cat cert.pem key.pem > dfu.pem && rm key.pem)
     ```
3. **Grant it the SQL Security Manager role** on each SQL server (Access control (IAM) on the server). You can grant
   it on a resource group or subscription instead, but the server alone is the least privilege.

Then write the configuration and run `install`, as below.

## Configuration

The program reads `appsettings.json` from its own folder, then the machine's own file, `appsettings.<MACHINE>.json`.
Because the file name includes the machine name, several machines can share one folder and still each get their own
configuration. The program looks for that file in, in order:

1. the folder given by `--config <dir>`;
2. the folder in the `DFU_CONFIG_DIR` environment variable;
3. the `config` folder beside the `bin` folder the program is in (for `C:\Program Files\ACS Solutions\DynamicFirewallUpdater\bin`,
   that's `C:\Program Files\ACS Solutions\DynamicFirewallUpdater\config`);
4. the same, starting from the working directory.

`install` records the folder in the service's definition, so the service always uses the one you installed with.

The setup script writes this file. To write it by hand, copy [`template.appsettings.json`](DynamicFirewallUpdater/Config/template.appsettings.json) to that folder, rename it
`appsettings.<MACHINE>.json`, and fill in the IDs from the portal. Each directory's service principal needs exactly
one credential:

| Setting | Use |
|---|---|
| `CertificateThumbprint` | A certificate in the CurrentUser or (Windows only) LocalMachine `My` store. Best on Windows. |
| `CertificatePath` | A PEM file (certificate and key) or a `.pfx`/`.p12` file, relative to the configuration folder. Best on Linux. Add `CertificatePassword` for a PFX that has one. |
| `Secret` | A client secret. It sits in the file in plain text: `install` warns if other users can read it. |

Optional settings, shown with their defaults:

```json
"Schedule": {
  "IntervalSeconds": 120,
  "TimeoutSeconds": 60
},
"CGNAT": {
  "SubnetLength": 24,
  "TTL": 2
}
```

`IntervalSeconds` (30 to 86400) is the time from the start of one check to the start of the next. A check still
running after `TimeoutSeconds` is abandoned. A misspelt setting is an error, not ignored.

Any setting can also be given as an environment variable (`Schedule__IntervalSeconds=300`) or on the command line
(`--Schedule:IntervalSeconds=300`).

## Deployment

Put the program in a folder of its own, outside your user profile, for example
`C:\Program Files\ACS Solutions\DynamicFirewallUpdater\bin` on Windows or `~/.local/lib/dynamicfirewallupdater` on
Linux. `install` on Windows refuses to register a program under your profile or `%TEMP%`.

## First run

Check the configuration by running one check in a console:

```
DynamicFirewallUpdater --config <dir>
```

It logs what it did and exits: `0` if every server was updated or already current, `1` if a check failed for any
server or directory, `2` for a configuration error. `--schedule` keeps checking, as the service does, until a key
press or Ctrl+C.

## Running as a service

### Windows

From an ordinary (unelevated) console:

```
DynamicFirewallUpdater install --config <dir>
```

It asks for elevation through one UAC prompt, and the rest runs in a new window. It:

- registers the `DynamicFirewallUpdater` service: automatic (delayed) start, running as its own virtual account,
  `NT SERVICE\DynamicFirewallUpdater`, which needs no password and has the least privilege;
- lets that account read the configuration folder, use the private key of each certificate the configuration names
  by thumbprint, and write its log to `%ProgramData%\DynamicFirewallUpdater\logs`;
- offers to move a certificate that's only in your own store into the machine store, where the service can use it.
  The key is no longer exportable afterwards, and only administrators, SYSTEM and the service account can use it, so
  a one-off check in the console then needs an elevated window;
- offers to restrict a settings file or certificate file holding a secret that other users can read;
- offers to delete any scheduled task that runs `DynamicFirewallUpdater`, the old way of running it, whatever it's
  called, so that the task and the service don't both run;
- starts the service.

`--account` runs it as another account instead: `LocalService`, `NetworkService`, a group managed service account
(`DOMAIN\name$`), or a user (`DOMAIN\user` or `.\user`), whose password it prompts for and grants "Log on as a
service". `LocalSystem` is refused. `--name` chooses another service name.

The service logs starts, stops, warnings, errors and every rule it changes to the Application event log (source
`DynamicFirewallUpdater`), and everything at Information and above to its file log.

### Linux

As yourself, with no sudo:

```
DynamicFirewallUpdater install --config <dir>
```

It writes `~/.config/systemd/user/dynamicfirewallupdater.service`, enables and starts it, and warns if a file
holding a secret is readable by other users. The unit runs as you, while you're logged in. To keep it running after
you log out as well: `loginctl enable-linger $USER`. Its log: `journalctl --user -u dynamicfirewallupdater`.

### On both

- `DynamicFirewallUpdater status` shows whether it's installed and running.
- `DynamicFirewallUpdater uninstall` stops and removes it.
- To upgrade, replace the program and run `install` again: it updates the service in place. Running `install` again
  is also how to apply a change of folder or account.
- After a fault it restarts after 15 seconds. On Windows: 15 s, 15 s, then every 60 s, the count resetting after a
  day. On Linux: five failures in ten minutes leave the unit failed, for monitoring to see.
- A configuration error isn't retried on Linux (exit code 2). Windows can't exempt one exit code, so there it's
  retried: after the first two retries, at most once a minute, each attempt logged to the event log.
- After editing the configuration, restart the service (`Restart-Service DynamicFirewallUpdater`, or
  `systemctl --user restart dynamicfirewallupdater`).

## Logging

Logging uses [Serilog](https://serilog.net/), configured in the `Serilog` section of `appsettings.json`, which the
machine's own file can override. The sinks are named (`Console`, `Debug`, `File`): an override from older
versions that numbers them, such as `Serilog:WriteTo:2:Args:path`, must become `Serilog:WriteTo:File:Args:path`, and
`install` refuses the old form with a message saying so. The default level is Information. Set `"MinimumLevel": "Debug"` to see every check,
and the configuration it read, with secrets redacted.

On Windows, a console run also writes a daily file to `%TEMP%`, as `DynamicFirewallUpdater-<date>.log`. The service
writes to `%ProgramData%\DynamicFirewallUpdater\logs` instead.

## Support

Raise an issue on this repository.
