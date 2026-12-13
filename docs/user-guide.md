# User guide

A tour of the window, page by page. The interface follows the system language: German on a German system,
English everywhere else. This guide uses the English labels. All screenshots show sample data from demo mode.

The sidebar has three sections: **Protection**, **Network** and **Tools**.
A number next to a page counts its critical findings (red) or warnings (yellow). The small `ⓘ` buttons
hold longer explanations, so that the pages themselves stay short. The menu at the top of the
sidebar has *check again* (`Ctrl+R`), *save report* (`Ctrl+S`) and *settings* (`Ctrl+,`).

Picket follows the desktop's light or dark style:

![The overview in the light style](screenshots/overview-light.png)

## Overview

![Overview](screenshots/overview.png)

The card at the top answers the main question: green when everything important is fine, yellow with
warnings, red as soon as something is critical. Below it:

- **Needs attention** lists everything critical or worth a warning. When there is nothing to do, it is gone.
- **Recent events** shows the last messages of the watcher, or offers to switch it on.
- **This laptop**: model, system, kernel and BIOS version.

### Findings

Every finding is a row you can open. The symbol in front shows its state: critical, warning, unclear (could
not be checked), a note, or a green check mark. **Fix …** appears on the row when Picket can apply the remedy
itself; you see the commands before anything runs. Inside the row you find:

- why it matters,
- what was actually found on this machine,
- a recommendation, with commands you can copy,
- **Accept**, for decisions you have made consciously. An accepted finding no longer counts
  or triggers notifications. If the finding changes, for example a fourth open port appears where you
  accepted three, it comes back.

A banner at the top appears when some checks need root data (firewall rules, the names of other users'
processes, the password check). **Unlock** collects it through the system's password dialog; the
data is kept for 24 hours.

On the other pages, too, findings that need attention come first and the remaining checks last.

## Protection

### Firewall

![Firewall](screenshots/firewall.png)

- Switch `ufw` on or off, and choose what happens to incoming connections that match no rule.
- **Add rule** opens a form for a rule: allow, block, reject or rate-limit; incoming or outgoing;
  port, protocol, address. The resulting `ufw` command is shown as you type.
- Blocking rules are placed first, so that an older *allow* rule cannot override them.
- **Blocked domains** blocks a host name for all programs on the laptop through an entry in `/etc/hosts`.

Every change shows the command and asks for your password. The existing rules can only be read with root
data; until then the list says so.

### Antivirus

Checks that ClamAV is installed, that its signatures are current and that the update service runs. A scan
of the download folder, the home directory or `/tmp` can be started and cancelled here. Picket never deletes
anything it finds.

### Programs & updates

Pending `apt` updates and how many of them are security updates, updates only available through Ubuntu Pro,
snaps, Flatpaks, firmware, a pending restart, packages that have no update source, and third-party
package sources.

### System & firmware

Disk encryption (LUKS), swap, Secure Boot, the firmware security level reported by `fwupd` (HSI), AppArmor,
CPU vulnerabilities, kernel hardening settings and whether a backup has run recently.

### Accounts & access

User accounts, who has administrator rights, the SSH server, permissions in `~/.ssh`, SSH keys without a
passphrase, automatic login and the screen lock.

## Network

### Connections

![Connections](screenshots/connections.png)

Four tabs: the live view, the programs, the open ports and the checks.

In the first two, the five tiles count the open connections by where the other side is: Internet, local
network, VPN, container/VM and the laptop itself. **Click a tile** to show only that destination; the number
of peers and programs appears when the mouse rests on it.

**Live view.** The chart shows the total throughput of the last two minutes, taken from the kernel's
interface counters. It includes everything, also UDP and QUIC. Below it, programs on the left, remote hosts on the right, one line per pair. Moving dashes
mean measured traffic, and they move in the direction the data flows. Hover over a box to highlight its
connections. Click a **program** to open its list of connections; click a **host** to record its traffic,
close the connection or block it. A dotted line and a faded box mean the connection has closed.

**Programs.**

![The list of programs](screenshots/connections-programs.png)

Each program with its connections. `→` is outgoing, `←` incoming. The `⋮` menu on a connection offers
*Capture*, *Close connection* and *Block peer*. Closed connections stay in the list, faded and marked
*closed*.

**Open ports.** Services waiting for incoming connections and from where they can be
reached. When the firewall is on and its rules are readable, a port the firewall closes is marked
*Blocked by the firewall*. Ports published by Docker stay marked as open: Docker bypasses `ufw`.

**Checks.** The findings about the network. A number on the tab means that some need attention.

How long closed connections stay visible is set under *Settings*: not at all, 5 minutes, 30 minutes
(the default) or until the app is closed.

### Devices on the network

![Devices](screenshots/devices.png)

The devices this laptop has recently exchanged packets with, per network: address, hardware address,
manufacturer and name. **Search network** sends one small packet to every address of the subnet, which
also finds devices that have been silent.

The `⋮` menu lets you give a device a name of your own and check which common services answer on it.
Unencrypted or typically unprotected services are flagged.

A device is marked **New** when it appears after you have searched the network once.

### Capture

![Capture](screenshots/capture.png)

Records the laptop's packets with `tcpdump`. **What is recorded** limits it to one interface, remote
address, port or protocol; with an address filled in, you can also close its connections or block it there.
The list shows time, direction, program, remote side, protocol, size and a description: the name asked for
in a DNS query, the server name in a TLS handshake, the first line of an unencrypted HTTP request.

- **Who with whom** sums up the remote sides by data volume; *Only this one* narrows the list to one of them.
- The search field filters by name, address or protocol.
- **Save as .pcap** saves the raw capture, for example to open it in Wireshark.

The content of HTTPS connections is encrypted and stays unreadable. A capture stops when you stop it, when
Picket ends, after 15 minutes or after 200,000 packets.

### Docker

![Docker](screenshots/docker.png)

Running containers with their images, ports and privileges. For a port that is open to the network,
**Restrict …** rewrites the line in the compose file so the port binds to `127.0.0.1`, shows the change
first, keeps a backup of the file and recreates the container.

The checks also point out containers that keep restarting, containers whose mounted folders or compose
file are gone (usually because the project was moved), and stopped containers that will open a port to the
network when they start again.

**Check images** asks Trivy for known vulnerabilities (critical and high) in the images of the running
containers.

## Tools

### Deep check

Slower inspections, run on request:

- access keys and passwords in plain-text files in your home directory (only the path and the kind are
  reported, never the secret),
- programs that start by themselves,
- set-uid files that belong to no package,
- system programs whose checksum no longer matches their package,
- a Lynis audit without root rights.

**Look up known vulnerabilities online** asks osv.dev about packages installed with cargo, pip or npm. The
list of names and versions is shown before it is sent.

### History

![History](screenshots/history.png)

**Messages**: what the watcher has reported. **Connections**: per day, which program talked to whom, with
data volume, country and operator. Recording only happens while the watcher is on.

### Settings

- **In the background**: the watcher, the icon in the top bar and starting at login; see below.
- **“Connections” page**: live updates, how long closed connections stay visible, host names.
- **Data and report**: download or refresh the country database and the domain blocklist, and save all
  findings as an HTML page.

## The icon in the top bar

While Picket runs, its logo sits in the top bar next to the icons of other programs. A red mark on it means
that the last check found something critical.

- Click the icon to bring the window back or to open its menu, depending on the desktop. The menu shows the
  result of the last check and offers *Open Picket*, *Check again* and *Quit*.
- With the icon, closing the window only puts it away: Picket keeps running, checks again every ten minutes
  and keeps the icon up to date. A virus scan or a capture that is running continues. *Quit* in the menu
  (or `Ctrl+Q`) ends the program.
- **Start at login** starts Picket with your session, without a window.
- Switch the icon off under *Settings* and closing the window ends Picket as before.

The icon needs a desktop that shows such icons. Ubuntu does; on plain GNOME the *AppIndicator* extension
adds them. Without it nothing changes: there is no icon, and closing the window ends Picket.

## The watcher

Switched on in the settings (or with `picket watch on`), a systemd user timer runs a check every five
minutes. It compares the result with the previous round and sends a desktop notification when:

- a finding becomes critical or a warning,
- a port becomes reachable from the network,
- a new device appears on a network you have searched before,
- a program connects to the Internet for the first time,
- the laptop joins a network it has never been on while the firewall is off,
- a program is set up to start by itself, or an existing entry runs a different command: autostart folder,
  your systemd units, your crontab. Entries that run something from a temporary folder, and lines in your
  shell's start files that download code, are reported as critical,
- an SSH key is allowed to log in to your account (`~/.ssh/authorized_keys`),
- an account joins a group that can become root (`sudo`, `admin`, `wheel`, `docker`, `lxd`) or has UID 0.

A program reaching a new country, or a new network with the firewall on, is noted in the history without a
notification. The first round only records the starting point.
