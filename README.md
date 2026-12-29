# EZ OpenVPN Toolkit - Web GUI

This project includes a local Web GUI and can be packaged for Windows and Linux.

## What It Does

- Starts a local HTTP server on `127.0.0.1`.
- Opens your default browser automatically.
- Provides UI workflows for:
- server initialization
- client creation/revocation
- package generation (Windows/Linux/FlexEdge)

## Run In Python

Install Python build dependencies first:

```bash
python -m pip install -r requirements.txt
```

From this folder:

```powershell
python web_app.py
```

The app will auto-open in your browser at a local URL similar to:

`http://127.0.0.1:8765/`

## Command-Line Options

Works with `python web_app.py` and the built executables.

| Option | Description |
| --- | --- |
| `--port N` | Web UI TCP port (1-65535). Skips the port prompt and uses exactly this port (fails if it is in use). |
| `--host ADDR` | Address to bind. Default `127.0.0.1`. |
| `--no-browser` | Do not open a browser. |
| `--no-idle-timeout` | Do not shut down after 90 seconds without web activity. |
| `--allowed-host NAME_OR_IP` | Also accept requests addressed to this hostname/IP (repeatable). With a non-loopback `--host`, the machine's own address is accepted automatically. Requires a password. |
| `--open-firewall` | Open the Web UI port in the server firewall (firewalld, ufw or iptables) until the app exits. Needs root or `sudo`. |
| `--sudo-keepalive` | Ask for the sudo password once at startup and keep it fresh while the app runs, so the "This Machine" buttons below work without running the whole app as root. |
| `--no-firewall` | Never touch the firewall (also skips the prompt). |
| `--firewall-source IP_OR_CIDR` | Restrict the firewall rule to this source. Default: your ssh client's IP. Use `any` for no restriction. |
| `--no-password` | Do not require a password. Only allowed with a loopback `--host`. |
| `--ask-password` | Prompt for a password even on a desktop session. |

Without `--port`, the built executable asks for the port: a popup on a desktop session, or a terminal prompt (`Web UI port (1-65535) [8765]:`) when no display is available. When no display is available, the browser is not opened either.

### Password Protection

When no display is available (for example over SSH), the executable asks for the port and then for a password (at least 8 characters, entered twice, not echoed). You enter the same password on the sign-in page when you open the Web GUI.

- The password is kept in memory only (salted PBKDF2 hash) and is set again each time the app starts.
- Every page and API call requires sign-in. A session lasts 12 hours or until the app restarts.
- After 5 failed attempts in a minute, sign-in is blocked until the minute is up.
- For unattended starts, set the `EZ_OVPN_PASSWORD` environment variable (at least 8 characters). Without a terminal and without this variable, a headless start is refused.
- On a desktop session the app is not password protected unless you pass `--ask-password` or set `EZ_OVPN_PASSWORD`. A non-loopback `--host` always requires a password.

### Reaching The Web GUI By Public IP

Binding to a non-loopback address makes the app reachable from the network. Use it only for temporary setups and keep the password strong: traffic is plain HTTP, so the password and session cookie are not encrypted in transit.

```bash
./EZ-OpenVPN-Toolkit-Web --port 8765 --host 0.0.0.0 --no-idle-timeout
```

With a non-loopback `--host` the app asks whether to open the port in the firewall (or use `--open-firewall`). By default the rule only allows your ssh client's IP, is added at runtime (firewalld) and removed when the app exits. `kill -9` or a crash skips the cleanup: a firewalld rule then disappears on reload or reboot, but ufw/iptables rules stay until you remove them. The app does not change a cloud provider's firewall (for example a Linode Cloud Firewall); open the port there yourself.

### Deploying To This Machine And VPN-Only Access (Linux)

On Linux, once the server is initialized, a **This Machine** panel appears under the Server section:

- **Deploy Server Setup To This Machine** runs the same deploy script as the Linux package directly on the machine the app is running on (installs OpenVPN, copies the files to `/etc/openvpn/server`, configures the firewall and SELinux, starts the service) and shows its output. It needs root: start the app with `--sudo-keepalive`, with `sudo`, or have passwordless sudo.
- **Make Web UI VPN-Only** stops the Web UI listening on its public address and moves it to this machine's VPN tunnel address (the `tun0` address, e.g. `http://10.0.0.1:8765/`). The port is opened on the VPN interface first, then the listener moves, then the public firewall rule is removed. Reconnect from a device that is on the VPN and sign in again. It needs the tunnel to be up (deploy first) and a password set. The VPN-side firewall rule is runtime-only and is removed when the app exits.

The OpenVPN management interface is bound to `127.0.0.1` only. When deploying on SELinux systems the script also labels the management port and points OpenVPN's log, status and IP-pool files at locations its SELinux policy allows.

### Running On A Remote Server Over SSH

```bash
./EZ-OpenVPN-Toolkit-Web --port 8765 --no-idle-timeout
```

Enter the port and a password when prompted. Then, from your own machine, open an SSH tunnel and browse to `http://127.0.0.1:8765/` (the local port can differ from the server port, e.g. `-L 9000:127.0.0.1:8765` and `http://127.0.0.1:9000/`):

```bash
ssh -L 8765:127.0.0.1:8765 user@server
```

Keep the default `--host 127.0.0.1` and use the tunnel. The Web GUI generates certificates and keys, so avoid exposing it directly with `--host 0.0.0.0`. On Linux the server needs `openssl` and `openvpn` installed.

## Connecting Linux Clients (NetworkManager)

The generated server configuration is a **split tunnel**: it pushes only the VPN tunnel network and the client networks, never a default route or DNS servers. Internet traffic keeps using the client's normal gateway.

NetworkManager does not honor that by default. After importing a client `.ovpn` file, mark the connection as "only for resources on its network", or all internet traffic is sent into the VPN and the client appears to lose internet access (the server does not NAT client internet traffic):

```bash
nmcli connection modify "<connection name>" ipv4.never-default yes
nmcli connection down "<connection name>"; nmcli connection up "<connection name>"
```

In the GUI this is the IPv4 setting **Use this connection only for resources on its network**. To check, connect and run `ip route get 1.1.1.1`: it should go via your normal interface (for example `wlo1`), not `tun0`. Running the profile with plain `sudo openvpn --config client.ovpn` is not affected.

## Build Windows Executable

Use the provided build script:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_web_gui_exe.ps1
```

Or use the unified build script:

```bash
./build_web_gui.sh windows
```

Output:

- `dist\EZ-OpenVPN-Toolkit-Web.exe`

Behavior:

- Runs as a windowed app (no console window).
- Starts the local server.
- Opens your default browser to the Web GUI.

## Build Linux Executable

Use the Linux build script:

```bash
./build_web_gui_linux.sh
```

Or use the unified build script:

```bash
./build_web_gui.sh linux
```

Output:

- `dist/EZ-OpenVPN-Toolkit-Web`

Behavior:

- Starts the local server.
- Opens your default browser to the Web GUI.

## Build Linux AppImage

Build from the Linux executable:

```bash
./build_web_gui_appimage.sh
```

Or use the unified build script:

```bash
./build_web_gui.sh appimage
```

Output:

- `dist/EZ-OpenVPN-Toolkit-Web-x86_64.AppImage`

Notes:

- Build on Linux for Linux targets.
- `appimagetool` must be installed on the build machine.

## Unified Build Command

Use one command that auto-selects a sensible default target:

```bash
./build_web_gui.sh
```

Build with cleanup first:

```bash
./build_web_gui.sh --clean
```

Build a specific target with cleanup first:

```bash
./build_web_gui.sh --clean appimage
```

Default behavior:

- Linux/macOS: builds Linux executable
- Windows environments with PowerShell: builds Windows `.exe`

## Distribute

You can distribute the generated executable or AppImage from `dist`.

Data (clients, server config, certificates, logs) is stored relative to where the app runs.
