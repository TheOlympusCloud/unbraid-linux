# unbraid for Linux

unbraid is a split tunneling VPN client that gives every app its own route, and any website too. Your banking app can
skip the VPN while a streaming app leaves from the US, a second app from Italy and everything else from the Netherlands,
all at the same time. If you use Tailscale or NetBird, your home network stays reachable too.

This is the Linux version of [unbraid for Android](https://github.com/Quiet-Crafts/unbraid) 3.9.3, made by Quiet
Crafts: the same look laid out for a computer, the same code where Linux allows it, and the same features but for
[a few](#differences-from-the-android-app). It runs on Debian 13 and later, Ubuntu 24.04 and later, Arch Linux, and the
distributions built on them, on x86-64.

It is an unofficial community port, not affiliated with or endorsed by Quiet Crafts: please report its problems here,
not to them.

![Routes: the connection, the default route and the exceptions, and the exits in use](docs/screenshots/routes.png)

## What it works with

You bring the VPN. unbraid has no servers of its own and works with the accounts and servers you already have.

You can sign in with NordVPN (NordLynx, OpenVPN, Double VPN and Onion over VPN), Mullvad, Private Internet Access, IVPN,
AirVPN (with an API key: WireGuard, OpenVPN, or whichever gets through) or ExpressVPN. For Surfshark you add your
WireGuard key once, and for Windscribe (or AirVPN without an API key) you paste one WireGuard config from their website.
After that you choose from the servers your plan includes. For Proton VPN (Free included) you add the WireGuard config
of the server you want; [its other servers](#proton-vpns-server-lists) take one more step. You can also import your own
WireGuard or OpenVPN config, paste a Shadowsocks key, add a FortiGate SSL VPN gateway (the work VPN FortiClient and
openfortivpn connect to), use a SOCKS5 proxy that runs on your computer (`ssh -D`, a proxy client), or join a Tailscale
or NetBird network (a self-hosted Headscale or NetBird server works as well).

Routes can mix providers. One app can use Mullvad in Sweden while another uses NordVPN in Japan. A WireGuard route can
also go through another route first (*Via*), even one from another provider.

## How it works on Linux

```
apps -> TUN -> unbraid-engine -> rules: DNS, your domains, networks and websites, home, LAN, the app's route, default
                                 |- one WireGuard, OpenVPN, Shadowsocks or FortiGate exit per location
                                 |- a SOCKS5 proxy on this computer
                                 |- Tailscale and NetBird nodes (home)
                                 '- direct
```

unbraid comes in two parts:

- **The app** (`unbraid`) is the window you use: routes, apps, profiles, statistics and settings. It keeps your setup,
  talks to the providers and decides what runs. Closing the window keeps a connection running, as leaving the Android
  app keeps its VPN; the tray (where your desktop has one), the launcher or `unbraid` brings it back.
- **The engine** (`unbraid-engine.service`) is a system service: sing-box's own Linux daemon, built with the same
  patches as the Android engine. It needs root for the TUN interface and routes, and nothing else. The app reaches it
  over a local socket; the engine knows which user connects, and asks polkit before anyone first takes charge of it
  (a user at the computer is let through without a question; system accounts never are) and before one user takes over
  another's connection. It runs in a systemd sandbox: only the capabilities networking needs, the system read-only, no
  home folders.

Each TCP and UDP connection is routed by the program that owns it, which the engine looks up for every connection. An app
is a desktop entry (what your launcher lists), resolved to the programs it starts: the program itself, the folder it is
installed in (so its helpers follow it), Flatpak apps by their program's name and Snaps by their folder. A wrapper in
front of the program (`env`, `prime-run`, `gamemoderun`, `firejail`) is looked through. A program without a desktop
entry, such as a command-line tool, can be added by its file.

The engine knows a process by its program file. A script's is the interpreter that runs it (Python, Java, a shell), a
Windows program's is Wine, and an Electron app on Arch may share its Electron with others: every program they run shares
it. An AppImage runs its programs from a new folder each time. Such apps can't be told apart, so unbraid shows them
following the default route rather than offering them one of their own. Apps that run as one program, such as
LibreOffice's Writer and Calc, or a browser and its web apps, are one app to the engine and share one route: once you
give one of them a route, the others take it too.
Some apps leave part of their networking to a desktop service (KDE's file workers, GNOME's calendar and online
accounts); that part follows the default route.

An app follows the default route until you choose one for it, and what you choose stays when the default changes, also
when it is the default's own route. A route that carries a default can't be removed until another is chosen. When you
remove another route, its apps follow the default route again. An app whose route is missing for any other reason is
blocked, and without its default route unbraid doesn't connect. While an app is on Block, or on a VPN route other than
the default, a connection the engine knows is yours but can't tie to a program is refused rather than sent through the
default route. That isn't every one: a program that sends one UDP packet and quits can leave no trace of whose it was,
and that packet follows the default route, with your real address if that is Direct. Connections from containers,
virtual machines and other users have no program of yours behind them and keep the default route too. Ping never says
which program sent it: with Direct as the default route and apps on a VPN it is refused, unless you turn on *Ping over
your normal connection* (Settings, VPN behaviour). While an app is on Block it is refused whatever that says.

DNS is answered with fake addresses and looked up again on the exit the app really uses, so a site sees the country you
picked for that app, and the lookups your router would have seen go through the engine too. A name under a domain one of
your networks gives, such as a work VPN's own domain, is the exception: no exit knows it, so it is looked up on that
network, through it, unless you gave that name a VPN route or blocked it (Domains and networks through a route, and
Websites and Block, below). Linux can't leave single apps out of a tunnel, so Direct apps pass through the engine and
leave directly. Traffic to a network the computer has a route of its own for, such as your local network or a work VPN's
networks, goes there as the system routes it, around the engine. Only the default route, the routes your apps,
websites, domains and networks use, and the routes those go *Via* are connected.

While connected, unbraid checks about once a minute that each route still carries traffic. A provider's route that
stopped is moved to another server of its location, and with the port on Automatic to another port; when that doesn't
help, the next tries wait 2, 5, 15 and 30 minutes, and then the route says *Doesn't work on this network* until it
answers again. Another location or another network gives it new tries. One of your own servers is never moved: it says
*Not answering*. *Check internet access* in the route's sheet turns this off for a server that only reaches a private
network; it is still checked while a provider's route goes through it (*Via*), as that one isn't moved while the first
is down. The switch is off from the start where the settings don't say which it is: a FortiGate gateway, or an OpenVPN
file without a `redirect-gateway` line (many servers send that line only once connected). A Shadowsocks server with a
plugin carries TCP only, so calls and other UDP traffic don't work through it.

If a changed setup doesn't start and neither does the one before it, apps on a route stay offline, those on Direct keep
working, and unbraid keeps trying to connect again: after a while, or at once when you change something or the network
does. Each of these tries, and any change that restarts the tunnel, leaves a short moment in which nothing holds apps
back. If the disk is full when the engine has to start again, apps on a route stay offline too, but until there is room
most names can't be looked up, by Direct apps either. If the engine itself stops, unbraid connects again as soon as it
is back; until then apps use your normal connection, since on Linux nothing else holds them back, and a notification
says so.

For NordVPN, unbraid picks a server from the provider's low-load recommendations when it connects, unless you pinned
one. Server lists come from each provider's public API where there is one, and otherwise from
[gluetun-servers](https://github.com/qdm12/gluetun-servers).

## Install

Download the package for your distribution from the [Releases page](https://github.com/TheOlympusCloud/unbraid-linux/releases),
or build it (below).

Debian, Ubuntu, Linux Mint and their derivatives:

```bash
sudo apt install ./unbraid_3.9.3-1_amd64.deb
```

The engine service is enabled and started for you.

Arch Linux, EndeavourOS, Manjaro and their derivatives:

```bash
sudo pacman -U unbraid-3.9.3-1-x86_64.pkg.tar.zst
sudo systemctl enable --now unbraid-engine
```

To build that package yourself, run `packaging/build.sh`, which writes a `PKGBUILD` and the tree it packages to
`dist/arch/`, then `makepkg -si` there.

A FortiGate SSL VPN can also run inside unbraid, as a server of your own: Settings, Providers & servers, Add connection,
FortiGate SSL VPN, or import your openfortivpn config file there (its host, port, username, password, realm and
`trusted-cert` are read; routing, DNS and pppd settings are left out, because unbraid decides what goes through the
tunnel). The engine connects with its own FortiGate client, so neither openfortivpn nor pppd runs. A trusted certificate
is the SHA-256 that openfortivpn shows and takes in `trusted-cert`; without one, the gateway's certificate must be signed
by an authority your computer trusts. Two-factor codes, single sign-on (SAML) and signing in with a certificate aren't
supported yet. Apps on its route ask the DNS servers the gateway gives.

A VPN that reaches a work or school network, such as FortiClient, openfortivpn or one set up in NetworkManager, works
beside unbraid: names under its domain are looked up on its DNS server. If it routes only the work networks (a split
tunnel), they are reached through it. If it carries all traffic, unbraid's exits leave through it too, but a work server
is reached through it only from apps set to Direct, or on a private address while Local network bypasses the VPN is on;
other apps reach it through their own route, like any other server. Turn off your VPN provider's own app, and a VPN that
takes all traffic with two half routes (OpenVPN's `redirect-gateway def1`, openfortivpn's `--half-internet-routes`):
those routes come before unbraid's, so no app would reach its exit.

unbraid can tell you when a new version is out: turn on *Check for updates* in Settings, About & support. It never
installs one by itself: download the new package and install it over the old one. Your settings stay.

Upgrading the package restarts the engine, which ends the connection. unbraid, if it is open, connects again a few
seconds later; until then apps use your normal connection. Coming from 2.8.2, quit unbraid and open it again instead:
the open window is still the old version.

## Use

Open unbraid from your launcher. The first start plays a 16-second introduction, which a click or Esc skips. It plays
through GStreamer's good plug-ins, which the package recommends (`gst-plugins-good` on Arch); without them, the window
simply opens. Then a short welcome, which asks whether to check for new versions, leads to signing in. After that, give
apps their routes on the Apps page, and connect on Routes.

The window is laid out for a computer. The sidebar keeps the connection and its power button in view, with the pages:
Routes, Apps, Stats and Settings; in a narrow window it folds to icons. Apps is a table to search and sort, with the
selected app's route choices in a panel beside it, and a right click on an app or a route offers its choices at once.
Choosing a location opens a dialog: the countries on the left, a country's cities and servers on the right. A protocol
or the provider's blocking changed there waits for the location you click; closing the dialog leaves the route as it is.

Signing out of a provider also gives back the device slot this computer uses there. If the provider doesn't release it,
unbraid tries again over the next days, and the notice in Settings names the device in case you want to remove it
yourself. Dismissing that notice ends the tries.

| | |
|---|---|
| ![Apps: the table, the selected app's routes and a right-click menu](docs/screenshots/apps.png) | ![Stats: the week's data by route, and the apps and routes that carried it](docs/screenshots/stats.png) |
| ![Choosing a location: countries, then a country's cities and servers](docs/screenshots/location-picker.png) | ![Settings, Desktop: login, the tray, the window and the theme](docs/screenshots/settings-desktop.png) |
| ![The light theme](docs/screenshots/apps-light.png) | ![The smallest window, its sidebar folded to icons](docs/screenshots/smallest-window.png) |

Ctrl+/ lists every keyboard shortcut. The main ones:

| Keys | Does |
|---|---|
| Ctrl+1, Ctrl+2, Ctrl+3, Ctrl+, | Routes, Apps, Stats, Settings |
| Ctrl+F | Search apps |
| Ctrl+N | New route |
| Ctrl+Shift+C | Connect or disconnect |
| Ctrl+Shift+P | Pause 15 minutes |
| Esc | Close the open page or dialog |
| Ctrl+W, Ctrl+Q | Close the window, quit |

Settings, Desktop holds what a desktop app needs:
- start unbraid when you log in, connecting or not, with the window or with only the tray icon;
- keep it in the tray when the window closes (off, closing quits and ends the connection);
- remember the window's size and place;
- the theme: System follows your desktop's light or dark setting, or choose Dark or Light.

The tray icon sits in your panel's tray, on desktops that show status icons (KDE Plasma, Xfce, Cinnamon, MATE, LXQt and
others). It shows whether you're connected, paused or not connected, and its menu connects, disconnects, pauses for 5,
15 or 30 minutes or an hour (the time left shows while paused, and it resumes by itself), switches profiles and opens
the dashboard. GNOME has no tray of its own: the AppIndicator extension adds one (Ubuntu has it on by default), and the
icon appears once it is on. Without a tray, the launcher's menu and the command line below do its job, and closing the
window quits unbraid unless a connection is running: then the connection stays up, and the launcher brings the window
back.

The launcher's menu for unbraid can connect, pause and disconnect. The same works from a terminal:

```bash
unbraid connect             # connect (starts unbraid in the background if needed)
unbraid pause 15            # pause for 15 minutes; it reconnects by itself
unbraid status
unbraid disconnect
unbraid profile Work        # open Routes on a saved profile; Use there switches to it
unbraid quit
```

### The command line

Everything the window sets up can be set up from a terminal too: providers, your own servers, Tailscale, NetBird, routes
and their domains and networks, apps, websites, profiles, protection and the app's settings. The running unbraid carries
out each command exactly as the window does it, so a change shows in the window at once, and the other way round. A
command starts unbraid in the background when it isn't running (it needs your desktop session, as the window does).

```bash
echo "$MULLVAD_ACCOUNT" | unbraid provider sign-in mullvad --stdin account
unbraid locations mullvad --country se                   # countries, cities and servers to route through
unbraid route add --provider mullvad --country se --city Gothenburg
unbraid server import ~/work.conf --name Work            # WireGuard, OpenVPN or openfortivpn config
unbraid server fortigate --gateway vpn.example.com:443 --username me --password-file ~/.forti
unbraid server add-proxy --port 1080 --name Tunnel        # a SOCKS5 proxy on this computer; --username, --udp
unbraid server set-proxy Tunnel --program ssh             # the program that runs it, kept on Direct
unbraid route add --own Work
unbraid route destinations Work --set "corp.example.com 10.20.0.0/16" --vpn-dns on
unbraid app set firefox Sweden                            # a route by id or name, default, direct or block
unbraid website set example.com Sweden                    # whichever app opens it; direct or block too
unbraid website import ~/blocklist.txt                    # block a list: one website a line, or a hosts file
unbraid route via Japan Sweden                            # Japan's tunnel goes through Sweden's first; off undoes it
unbraid route check-internet Work off                     # a server that only reaches a private network
unbraid route default direct --profile Travel             # edit a saved profile, not the one in use
unbraid profile use Travel                                # what no profile holds yet is saved first, as Previous
unbraid profile move Travel -1                            # one place up in the list; 1 is down
unbraid profile network wifi Travel                       # switch to it by itself on any Wi-Fi; cable too
unbraid profile network wifi Home --name "My house"       # one Wi-Fi's own profile; --off ends it
unbraid home trusted-wifi add                             # trust the Wi-Fi you're on
unbraid home trusted-wifi on                              # reach home directly on the Wi-Fi you trust
unbraid settings direct-ping on                           # ping over your normal connection
unbraid settings updates on                               # tell you when a new version is out; off until you say so
unbraid stats on                                          # record statistics, on this computer only; off again: off
unbraid stats websites off                                # the same without the websites
unbraid report                                            # a text for a bug report: no names, keys or addresses
unbraid tailscale server --url https://headscale.example.com --auth-key-file ~/.ts-key
unbraid tailscale login --direct                          # sign in with the browser past your exit node, see below
unbraid tailscale devices                                 # everything on your tailnet, by the name the console gives it
unbraid tailscale ping my-phone                           # directly or through a relay, and how long it takes
unbraid tailscale send my-phone ~/photo.jpg
unbraid tailscale receive off                             # refuse files other devices send here
unbraid tailscale incoming on                             # let your tailnet's devices connect to programs here
unbraid netbird sign-in                                   # gives the page to open; --setup-key-file for a key instead
unbraid netbird devices                                   # your NetBird network's devices; ping NAME asks one
unbraid route add --netbird-exit gateway                  # a route through one of its exit nodes
unbraid dns set adguard                                   # your first filter covers VPN routes at once
unbraid dns set own --value "https://dns.example.com/dns-query, 9.9.9.9"  # up to three, asked in this order
unbraid dns names set lan 192.168.1.1 --through tailscale  # printer.lan and the like, answered at home
unbraid backup ~/setup.unbraid < ~/.passphrase            # your setup in a locked file; --include-keys for keys too
unbraid restore ~/setup.unbraid --yes < ~/.passphrase     # the setup in use is kept as a profile, unless --no-keep
unbraid server import ~/work.conf --for Work              # give a server restored without its keys its config again
unbraid route list --json                                 # every command: --json, --help
```

Secrets (accounts, keys, passwords, auth keys, Shadowsocks keys) are read from stdin or a file, never from the command
line, where other users can see them. Nothing asks a question: what needs your answer first, such as a provider's
connection limit, a weak cipher, a sign-in's second step, a Tailscale or NetBird server change that removes routes or
erasing statistics, stops with exit code 4 and says which option gives it. `unbraid --help` lists the exit codes. The
package installs the manual (`man unbraid`, `man unbraid-route-add`) and completions for bash, zsh and fish; `unbraid
completions <shell>` prints them.

Starting and connecting at login (Settings, Desktop) is the Linux counterpart of Android's Always-on.
Before you log in, while paused and if unbraid stops, apps use your normal connection.

### Signing in to Tailscale

Settings, Tailscale, Reach your tailnet turns it on. Then sign in with your browser or with an auth key, on Tailscale or
on a Headscale server of your own (set Server first). The browser opens only a sign-in page of the server you chose; a
link to another address is shown and asks first. The key is erased once it has signed this computer in, and the page
keeps saying how you signed in.

This computer joins your tailnet under its hostname. One that joined as `unbraid`, with an earlier version, takes its
hostname the next time it connects, and its MagicDNS name changes with it. A name you gave it in the Tailscale admin
console stays.

Another server is another tailnet: unbraid signs this computer out of the old one first, then removes the routes through
its exit nodes (their apps follow the default route), after warning you. It can sign out there only while connected, so
connect before the change. `unbraid tailscale server` does the same and needs `--yes` when such routes would go. Saving
the same server changes nothing. If the saved sign-in can't be read, connecting says so and nothing is deleted: try
again, or sign out of Tailscale and sign in again.

Signing out removes the routes through its exit nodes too. Your other routes stay on: the connection starts again once,
without Tailscale. If nothing else needs the VPN, it turns off, and the question says which of the two it will be.

A browser that goes through a Tailscale exit node can't load another company's sign-in page (Google, GitHub) before this
computer is signed in. If your default browser is one, unbraid asks to let it connect directly: it then uses your normal
connection and your own IP address until you are signed in, take it back (Settings, Tailscale), disconnect or quit
unbraid, and for ten minutes at most. In a terminal, `unbraid tailscale login --direct` does it and `--end-direct` takes
it back.

Tailscale uses one exit node at a time. With routes on two, the default route's node is used, or else the first route's;
the routes on the other one are blocked and say why, and the rest connects. A route also says so when Tailscale is
signed out, or its exit node is offline or no longer offered: its apps have no internet until then.

### Your tailnet's devices

With Tailscale on and unbraid connected, Settings, Tailscale, Devices lists every device on your tailnet by owner, under
the names the admin console gives them, and finds one by name or address. Click a device to copy its addresses or its
MagicDNS name, send it files, or ping it through Tailscale: up to five replies, each saying how long it took and whether
it came directly or through a relay.

### Sending files over your tailnet

With Tailscale on and unbraid connected, Settings, Tailscale lists the devices on your tailnet that take files, as
Tailscale's own Taildrop does: click one, pick one or more files, and they are sent; the page shows how far it got, and
the send can be cancelled. Files your devices send to this computer are saved in your Downloads folder (a name already
there gets a number, so nothing is overwritten), and a notification says so. Only your own devices can send you files,
or those your tailnet's access rules allow, and the tailnet must allow sending files at all: on Tailscale, turn on Send
Files in the admin console.

Receive files, on the same page, is on unless you turn it off. Off, every file is refused, and one arriving at that
moment is stopped. A file is refused too if it would leave less than 1 GB free on the disk the engine keeps it on, and at
most 32 arrive at once, 8 from one device. One that can't be saved because the disk your Downloads folder is on would be
left with less than 1 GB, or for any other reason, waits in the engine and a notification says so. unbraid tries again
every ten minutes while it is connected, and deletes the file if it still can't be saved after 24 hours. On a computer
with one disk, a file needs room for itself twice while it moves to Downloads.

### Letting your tailnet's devices in

Settings, Tailscale, Let devices reach this computer lets the devices on your tailnet connect to programs here, such as
SSH or a file server. It is experimental, off until you turn it on, and needs Reach your tailnet. On the other device,
use the address the page shows with the program's port. `unbraid tailscale incoming on` and `off` do the same.

Your tailnet's access rules decide who can connect: if nobody has changed them, usually every device on it. People
outside your tailnet stay out. Almost every program that accepts connections can be reached, system services included,
and this computer's own firewall still applies. Refused are apps on Block, apps you set to Direct, apps whose route
can't be used, the program of your SOCKS5 proxy, other users' programs and unbraid itself. While your default route is
Block or can't be used, only apps on a route that works can be reached. Every program here can see this computer's
tailnet address while it is on.

It works over IPv4 and while unbraid is connected. A change to your setup closes these connections for a moment, and
turning it off, signing out of Tailscale or turning off Reach your tailnet closes them for good.

### NetBird

NetBird links your own devices as Tailscale does, and works beside it or without it. It is new here and experimental.
Settings, NetBird signs this computer in with your browser or with a setup key, on NetBird's service or on a server of
your own (set Server first). Your own server needs an https:// address and a certificate from a public authority, and
browser sign-in works there if it offers it. The setup key is erased once the server has accepted it.

```bash
unbraid netbird sign-in --server https://netbird.example.com --setup-key-file ~/.nb-key
unbraid netbird status                                    # the connection, this computer's address, the exit nodes
unbraid netbird devices
unbraid netbird ping nas
unbraid netbird reach off                                 # stop reaching the network; a route's exit node still works
unbraid netbird domain on                                 # let your own server answer the names under its domain
unbraid netbird sign-out                                  # also removes this computer from the network
```

With Reach your NetBird network on, apps that go through unbraid reach its devices by address and by name, and the
private networks behind them. Devices lists them, to copy an address or ping one. Networks shared by website name only,
or with public addresses, aren't reached yet, and other devices can't connect to this computer through NetBird.

What you set up yourself comes first. A network or a domain that a route, your home WireGuard tunnel, Tailscale or
another VPN beside unbraid has stays there, whatever your NetBird server names. The one exception is the range of its
own devices, a /16 or smaller in 100.64.0.0/10, which comes before Tailscale's; a device's MagicDNS name still reaches
your tailnet. NetBird answers the names under its own domains. If your own server uses another domain, it answers there
only after you allow it, under Advanced.

A NetBird exit node can be a route's exit, chosen like a location. The routes of a profile share one: a route on a
second one is blocked and says why. While the node is offline, its apps have no internet.

unbraid leaves out what would identify this computer: its serial number, hardware ID and network card addresses are not
sent, and questions about its files, programs and certificates are not answered. A company server that checks them may
refuse this computer. [PRIVACY.md](PRIVACY.md) says what is sent.

### Domains and networks through a route

Any route can carry chosen domains and networks for every app, before the app's own route: a work FortiGate for
`corp.example.com` and `10.20.0.0/16`, a WireGuard server of your own for `git.example.org`, while each app keeps its
exit for everything else. Right-click a route on Routes (or open it) and choose Domains and networks. A domain covers
the names under it; a network is an IPv4 range of /8 or narrower. Where two routes' domains or networks overlap, the
more specific one wins (`corp.example.com` beats `example.com`, `10.20.0.0/16` beats `10.0.0.0/8`). In a profile not
in use, they go on that profile's own copy of the route. Their lookups, other than the addresses, go to that
route's DNS (a FortiGate's own, which knows the work names), and their connections through it, ahead of your local
network and home tunnels. It applies while the profile in use lists the route, which then stays connected even with no
app on it; while the route can't connect, they are refused rather than sent another way. A network your computer
reaches directly, such as the Wi-Fi's own, goes there around the engine whatever its route.

A DNS filter, or DNS servers of your own, set for VPN routes answers for these domains too, and may not know a work
network's names. Use this VPN's DNS for these domains, in the same dialog, keeps them on the DNS that route would ask
without it; everything else still goes to your servers.

For Tailscale, Settings, Local & home access, Advanced, Home subnets and domains through Tailscale takes domains beside
the subnets: their lookups go to your tailnet's DNS (MagicDNS, and the nameserver the Tailscale admin console sets for
that domain) and their connections through Tailscale, while Reach your tailnet is on.

### A proxy on this computer

A SOCKS5 proxy that one of your programs runs on this computer can be a route, or the default route: `ssh -D 1080 host`,
or a proxy client. Start it, then choose Settings, Providers & servers, Add connection, SOCKS5 proxy, and type its port,
and its login if it asks for one. unbraid only ever connects to it at 127.0.0.1.

Any user's program can listen on a port of 127.0.0.1, so unbraid checks whose it is: before anything goes to the proxy,
and every few seconds from then on. If no program listens there, another user's does, or another program than the one
you named, the proxy's route carries nothing and its card says why; your other routes stay connected, and the route
works again a few seconds after the proxy is back. This is a check every few seconds, not at each connection: another
user of the computer could take the port in between, and if unbraid itself is killed, the check stops with it. If
unbraid can't tell which of your programs listens there, it uses the proxy all the same. A proxy that runs as a system
service, under a user of its own (Tor as most distributions package it), counts as another user's and isn't used.

unbraid names the program that listens on the port as you add the proxy, and keeps it on Direct in every profile, so its
own traffic never goes back into the proxy. That holds for everything the program sends: with `ssh` named, your other
SSH sessions go on Direct too, and Stats leaves them out, as it can't tell them from what the proxy sends on. The
program stays on Direct when you remove the proxy, until you give it another route. A script's program is its
interpreter, which other scripts share, so it can't be named. A proxy whose program isn't named carries only the apps
you put on its route: it can't be the default, or take websites, domains or networks. A helper program that the proxy
starts, and that isn't part of the same app, follows its own route: put it on Direct too if you add it.

Lookups go through the proxy over TCP. Calls, video and other UDP don't go through it until you allow that on the proxy's
page, or with `--udp`: the proxy must support it (`ssh -D` doesn't), and another program on this computer could take over
the proxy's UDP port, read that traffic or fake replies. Until then UDP is refused, and so is ping while the proxy is the
default. Another port, login or program turns it off again. A proxy can't go through another route first (*Via*), nor
another route through it.

### One route through another (Via)

A WireGuard route can go through another route first: a NordVPN route inside a Mullvad one, say, or your own WireGuard
server inside your work FortiGate. The second server then sees the first server's address instead of yours, and the
first sees only that you connect to the second. Right-click the route on Routes, choose Change location, and pick the first
route under *Via*; it is saved at once, apart from the location. The route's mark then has two slashes, and the first
route's code stands beside its place.

The first route goes straight to its server and may be of any kind but a Tailscale or NetBird exit, a SOCKS5 proxy or a
Shadowsocks server with a plugin. The second must be WireGuard: a provider's route that isn't on OpenVPN (Private
Internet Access can't, as setting its tunnel up contacts its server directly), or a server of your own given by its IPv4
address. While the first route can't connect, the second one's apps have no internet: it never goes around it. If you
remove the first route, the second says *Entry route removed* and stays blocked until you choose another or *Straight to
the server*. A choice that can't work, or that would break a route already going through this one, isn't saved, and
unbraid says why. Both count towards a provider's connection limit, and the second is slower, as its traffic takes both
servers. Its packets are as large as the first route leaves room for.

Between two IVPN routes in different countries, the choice marked *one tunnel* uses IVPN's own multi-hop: the first
server passes the second route's tunnel on.

### A profile for each network

On Routes, Profiles, *Switch by itself*, choose the profile to use on any Wi-Fi, on a cable and on Wi-Fi networks you
name. While connected, unbraid switches a few seconds after the network changes, and never while one of its dialogs is
open. A named Wi-Fi's own profile wins over the one for any Wi-Fi, but only where that Wi-Fi is protected by WPA2 or
newer: anyone can copy the name of an open one. A profile you pick yourself stays until the computer joins another
network, rejoins this one, you change this network's profile, or unbraid restarts. When a switch can't be made, because
there is no room to keep your current setup as a profile or it would take a provider over its connection limit, Routes
and a notification say why, and unbraid tries again once that is solved.

unbraid learns the network from NetworkManager. On a computer without it (with systemd-networkd or iwd alone) nothing
switches by itself, and the page says so.

### The home tunnel on Wi-Fi you trust

At home your home WireGuard tunnel is a detour: the devices are next door. Settings, Local & home access, *Pause on
trusted Wi-Fi* reaches them directly on the Wi-Fi networks you list, and through the tunnel everywhere else. The rest of
the VPN stays on, and no other tunnel reconnects when the pause starts or ends; connections to home open again. *Local
names* that are answered at home are asked directly there too. Addresses in 100.64.0.0/10, Tailscale's range, stay in
the tunnel on any network, as they are never those of a Wi-Fi.

It pauses only on Wi-Fi protected by WPA2 or newer whose name NetworkManager gives, and not while another VPN has
replaced the computer's default route. Another protected network with the same name can't be told apart: if the computer
joins it, the home tunnel pauses there too. Changing to another home tunnel empties the list.

### Networks that block VPNs

*Junk packets*, in a WireGuard provider's Advanced settings, sends a few random packets before each connection starts,
which gets past some VPN blocking. The servers ignore them. It is off unless you turn it on.

*Disguise*, on IVPN's and Mullvad's pages in Settings, hides that it is a VPN. IVPN's carries the tunnel inside V2Ray,
which looks like an ordinary web request, to TCP port 80 of its server. Mullvad's carries it inside Shadowsocks, over
UDP. A route never connects without its disguise while it is on: if the provider has no server for it, the route's apps
have no internet. *Port* and *Junk packets* don't apply then, and it doesn't work together with *Via* yet.

When a tunnel in Mullvad's disguise stops answering, a route to a country or city moves to another server. One you
pinned to a server stays there, and tries up to seven other addresses and ports of that server. Each try takes about two
minutes, and the other routes reconnect with it.

IVPN's *Port* takes one of the listed ports or, under *Another port*, any UDP port from 5500–19999 or 30000–65000.

```bash
unbraid provider set mullvad disguise shadowsocks         # off again: off
unbraid provider set ivpn disguise v2ray
unbraid provider set ivpn port 12345
```

Some networks also block Mullvad's sign-in and server list. unbraid then asks for them at a fixed address of Mullvad's,
as Mullvad's own apps do; there is nothing to set.

### Mullvad's own servers only

Mullvad rents some of its servers. *Mullvad-owned servers only*, on its page in Settings, leaves those out. Connected
routes follow at once: one on a rented server stops and moves to an owned one, or its apps have no internet when its
country or city has none. The same happens when unbraid next reads Mullvad's list and it says that a server is rented.
After unbraid starts, these routes have no internet until it has read that list once. None of this applies to a server
you pinned.

```bash
unbraid provider set mullvad owned on
```

### Proton VPN's server lists

Proton's config file names one server, and unbraid connects only to that one, checked against the file. For the rest of
Proton's servers there are two lists. You choose on the sign-in form or later, on Proton's page in Settings:

- *Sign in for Proton's server list* signs in to Proton with your username and password, and a two-factor code if you
  use one. Proton gets a proof of the password, never the password, and unbraid doesn't save it. The session is saved,
  encrypted on this computer, until you disconnect it there or sign out. A security key as the only second factor
  doesn't work here.
- *Use third-party server list* takes Proton's servers from gluetun's list, which Proton doesn't check. A wrong entry
  there could send your traffic through a server that isn't Proton's. It is off until you turn it on.

unbraid reads the lists again while it runs. When a route's list is turned off or disconnected, or no longer has its
location, that route's apps have no internet until you choose another one. If you signed in to Proton VPN with an earlier
version of unbraid, the third-party list is on and your routes keep working as they did.

```bash
unbraid provider sign-in proton --field-file key=~/proton.conf
unbraid provider sign-in proton --field username=me --field-file password=~/.proton    # adds Proton's own list
unbraid provider disconnect proton                        # ends that; the account and its config stay
unbraid provider set proton third-party-list on
unbraid locations proton --list third-party               # or proton, or config for the file's own server
unbraid route add --provider proton --list proton --country nl
```

### IVPN's keys and devices

IVPN's tunnels also use a quantum-safe key, agreed when you sign in, so traffic recorded today stays safe from future
quantum computers. If IVPN doesn't send one, unbraid doesn't finish the sign-in. If you signed in with an older version,
the key comes with the next new key, when unbraid connects; IVPN's page in Settings says whether you have it. The computer
gets a new key once a week when unbraid connects, or as often as you choose under *New key*. A change that couldn't be
finished is tried again, and the route says so meanwhile.

If all the devices of your plan are in use, you can sign out the others from the sign-in form, which asks first. That
signs out every other device on the account, phones and IVPN's own apps too. On the command line, `unbraid provider
sign-in ivpn` stops with exit code 4 then, until you repeat it with `--sign-out-others`. If IVPN also asks for a code,
give the option again with it.

### Websites and Block

![Websites: each with the route it takes, Direct or Block](docs/screenshots/websites.png)

A website can have a route of its own, Direct or Block, which beats the route of the app that opens it. They are on
Apps, under Websites, or on the command line:

```bash
unbraid website set https://www.example.com/news Sweden   # example.com and every name under it
unbraid website set ads.example.com block
unbraid website list                                      # where each goes, and which don't apply and why
unbraid website remove example.com
unbraid website import ~/blocklist.txt                    # block every website in the list
```

Websites and the routes' own domains are one list: the more specific name wins, and a name in both stays with Domains
and networks. A name your tailnet, NetBird or your local network answers keeps its answer, unless the website is on
Block. A website opened at an address on your local network goes there. One on Direct whose name one of your networks
gives stays with that network, so a work site still loads over the work VPN beside unbraid. If such a site has a public
address, the connection usually follows the route of the app that opens it instead, also when the work VPN takes all
traffic. A name that many websites share, such as `co.uk`, can't be added. A service that uses other names too needs
each one added, and a browser that uses its own secure DNS keeps its app's route, since unbraid knows a website by the
name that is looked up.

Import list blocks many websites at once: one a line, or a hosts file (`0.0.0.0 ads.example.com`), up to 512 KB and
5,000 websites a profile. It says first what it adds and which lines it skips: ad blockers' filters, names a route
carries already, and what can't be a website. A website that is on the list already keeps its route. The window offers
to undo it right after.

`unbraid app set <app> block` refuses all an app sends, through your home networks and tailnet too. Devices on your
local network, and the networks of another VPN beside unbraid, stay reachable, as that traffic goes around the engine.
Lookups made through systemd-resolved can't be tied to the app that asked, so the names it uses may still be looked up;
nothing is then sent to them.

### Your own DNS servers

Settings, Protection, Your own servers takes up to three, separated by commas: DNS over HTTPS (`https://…`), DNS over
TLS (`tls://…`) or a plain IPv4 address. They are asked in that order. When one can't resolve a name (SERVFAIL), the next
is asked for it. When one can't be reached, or says nothing for a second and a half, the next is asked too, and the
failed one goes last for 30 seconds, or until its answer comes. Any other answer is final: a name a server blocks isn't
asked of the next one. While a server goes last, though, the others answer first, so a name only it blocks can get
through.

A server on your tailnet, in a home subnet, in your NetBird network or behind your home WireGuard tunnel is asked
through that tunnel, whichever route the app is on, and the page says so beside it. So `192.168.1.53,
https://dns.example.com/dns-query` asks the one at home first and the public one while home doesn't answer. A server in
a network that you send through a route (Domains and networks) is not asked at home: each route asks it through its own
tunnel, so only apps on that route reach it. Apps on other routes need a second server.

A server given by a name that one of your *Local names* covers (`tls://dns.corp.example` with a rule for `corp.example`)
is looked up by that rule's server and reached through its tunnel. While the rule can't run, the filter doesn't answer:
its name is asked nowhere else, and the page says so.

If your only server is on your tailnet, apps on a VPN route can't look up Tailscale's sign-in page when it asks you to
sign in again. Turn the filter off until you have, or keep a public server second.

### Local names

Names only your home network knows, such as `printer.lan`, are answered by a server you choose, through Tailscale,
NetBird or your home WireGuard tunnel: Settings, Protection (or Tailscale, or NetBird), Local names, or

```bash
unbraid dns names set lan 192.168.1.1 --through tailscale # or home, netbird
unbraid dns names list                                    # yours and your tailnet's, and whether each applies
unbraid dns names remove lan
unbraid dns tailnet-rules off                             # leave your tailnet's own DNS rules alone
unbraid dns netbird-rules off                             # and your NetBird network's
```

A rule covers the ending and every name under it; the longest ending wins. Its names go into that tunnel only. While
the tunnel is off, or doesn't reach the server, they don't resolve: unbraid asks no other server. They skip unbraid's
filter, but a blocked website stays blocked. A name that a route already carries (Domains and networks), or Tailscale
does, stays there: a rule for the same name is refused, and says which one has it. Without `--through`, a rule keeps the
tunnel it has, and a new one takes the first that reaches the server.

Your rule also comes before the names a work VPN beside unbraid gives, for the lookups that reach unbraid. With
systemd-resolved some don't: a network with a domain of its own that covers the name (a Wi-Fi that announces `lan`, a
work VPN's domain) is asked directly. The page still says the rule is applied.

Your tailnet's admin can set such rules too. Use your tailnet's rules applies them, after your own, your local network's
names and those of a work VPN. One in your tailnet is asked through Tailscale, a public one through your default route,
and the names are refused while that is Direct, Block or without a tunnel. The switch is on in a new setup and off in one
that comes from an earlier version, so nothing changes until you turn it on.

Your NetBird network can have such rules as well. They come after the tailnet's, *Local names* lists them with what each
one does, and Use your NetBird network's rules turns them off. A server that claims an ending many websites share, such
as `com` or `co.uk`, is listed and never used.

### Statistics

Off until you turn them on, on Stats, in Settings or with `unbraid stats on`, and kept on this computer only: the data
each app, route and server carried and when you were connected. They count each website you gave a route of its own too,
and no other site.

A route keeps one history for as long as the same thing carries it. Moved to another provider or server, or sent through
another route first, it starts a new one. The earlier figures stay beside it, marked *(older data)* if both would have
the same name.

Statistics from version 2.8.2 left websites out. If you turned them on there, Stats asks once whether to record these
websites as well. Until you answer, and after a no, their data counts under the app that opened them and no website is
recorded. *Websites* in Settings, Statistics, or `unbraid stats websites on`, changes it at any time.

### Backup and restore

Settings, Backup and restore saves your setup to a file locked with a passphrase you choose, and puts one back, on this
computer or a new one; signing in for the first time offers *Restore a backup* too. The file holds your routes, app and
website choices, favourites, profiles, own servers and settings. Your own servers' keys and passwords, and home
WireGuard, go in only with *Include server keys and passwords*, which needs a strong passphrase. Provider sign-ins, your
Tailscale and NetBird sign-ins, trusted Wi-Fi and statistics never do. A lost passphrase can't be recovered.

Before a restore, unbraid says what the file holds and what would be less protected with it: apps, websites, domains and
networks that would go from a VPN to Direct, stop being blocked or lose the DNS filter, and lookups that would go out
Direct. It says when traffic would leave through another Tailscale or NetBird device, when the default route would go to
a proxy on this computer instead of a VPN, and when a route would no longer go through another one first (*Via*), or
would be blocked because that one is now a proxy on this computer. It also names the DNS rules and own servers that
change. The setups that switching by network would run, and the profiles both setups have, are compared too. Then it
asks. If it is connected, it reconnects with the restored setup.

With *Keep my current setup* on, the setup in use stays as one more profile; your other profiles are replaced. Provider
sign-ins on this computer stay; on a new one, sign in to each provider again. A server restored without its keys keeps
its routes' apps offline until you give it its config again, in Settings, Providers & servers, or with `--for` as above.
If the config leads to another address, key or gateway than the backup kept, unbraid shows both and asks before it saves
it (`--accept-changes` in a terminal); of an OpenVPN server a backup keeps only the name, so it always asks. Choices for
apps that aren't installed yet are kept for 30 days.

Backups made by the Android and Mac apps can't be restored here, nor this version's there: each names apps in its own
way. [SECURITY.md](SECURITY.md#backup-files) describes the file.

### If your saved settings can't be opened

A locked keyring, a damaged file or settings saved by a newer unbraid don't cost you your setup: unbraid says why it
can't open them, leaves `~/.local/share/unbraid` as it is, and doesn't connect. Try again reads them once more, after
you unlocked the keyring or put a backup in their place. Start fresh, which asks first, removes your routes, sign-ins
and settings, and you set up unbraid again; your statistics stay. From a terminal:

```bash
unbraid recovery show
unbraid recovery try-again
unbraid recovery start-fresh --yes
```

Until then, every other command that needs your settings stops with exit code 4.

If `setup.bin` is the damaged file and `setup.bin.v1` is beside it, that one is your setup from before the update: copy
it over `setup.bin`, as under *Going back to 2.8.2* below, and try again. Start fresh deletes it too.

### Going back to 2.8.2

The first start after an update from 2.8.2 keeps your settings as that version saved them, sealed as before, in
`~/.local/share/unbraid/setup.bin.v1`. To go back, put them in place and install 2.8.2 again:

```bash
unbraid quit
cp ~/.local/share/unbraid/setup.bin.v1 ~/.local/share/unbraid/setup.bin
```

What you changed since the update isn't in that copy. Signing out of everything and Start fresh delete it.

## Build

You need Rust 1.99 or later and Go 1.26 (Go fetches the exact toolchain itself through `GOTOOLCHAIN`). The packages
need `dpkg-deb`, `fakeroot`, Python 3, and `cargo install --locked cargo-audit@0.23.0 cargo-auditable@0.7.7`: their build
stops on a crate with an advisory not reviewed in `app/.cargo/audit.toml`, and the app's binary carries its crate list.

```bash
engine/build.sh                                   # builds engine/out/unbraid-engine from sing-box v1.14.7 with the patches in engine/patches/
cargo run --release --manifest-path app/Cargo.toml   # runs the app from source (with a running engine; see below)
packaging/build.sh                                # writes the .deb and the Arch PKGBUILD to dist/
```

`packaging/build.sh` builds the app with the target folder and cargo's own named `/build` and `/cargo` in its paths, so
the binary names no folder of your computer and a build of the same commit with the same Rust gives the same file.

`engine/build.sh` keeps its work files in `~/.cache/unbraid-engine`; set `WORK` to use another folder. For a release,
`engine/build.sh source FILE.tar.xz` writes the engine's complete source, with every Go module it builds with, so it
builds without a network. The patches in `engine/patches/upstream` are the Android app's, for sing-box, four of its
modules (sing-tun, gVisor, wireguard-go and Tailscale), NetBird's client and its own wireguard-go, taken unmodified;
this app's own go on top. Together they stop the engine from writing the running configuration, which holds private
keys, to disk, give an OpenVPN tunnel a resolver inside it when its server pushes none, let the app's connection checks
look up their servers through the tunnel being checked, look up a name under another network's own domain (a work VPN's)
on that network, through it, check a FortiGate's certificate against openfortivpn's `trusted-cert`, offer the app the
calls the Android app makes in its engine library (those for signing in to a provider or to NetBird run in the app's own
unprivileged worker, not in the service), and name the daemon `unbraid-engine`. They also keep NetBird's own connections
and lookups out of the tunnel, and don't let it send this computer's serial number, hardware ID or network card
addresses. The engine is built with sing-box's OpenConnect support, whose FortiGate client the FortiGate servers use. To
try the app without installing it, run the engine and point the app at it:

```bash
sudo engine/out/unbraid-engine run --working-directory /var/lib/unbraid-engine --socket /run/unbraid-engine/engine.sock
UNBRAID_ENGINE_BIN=$PWD/engine/out/unbraid-engine cargo run --release --manifest-path app/Cargo.toml
```

## Test

```bash
(cd app && cargo test)        # the unit tests, every screen and the window's flows drawn headless, and the real engine
                              #   (once engine/build.sh built it) checking every compiled config and routing programs,
                              #   websites and blocks
engine/build.sh test          # the engine's patch tests
DISPLAY=:99 packaging/test.sh   # installs, runs and removes the packages in clean Debian 13, Ubuntu 24.04 and Arch,
                                #   checks that Debian 12 refuses the package, and keeps the built Arch package in dist/
```

`cargo test` saves a screenshot of each screen it visits in `app/target/screenshots`, in a 1280 x 800 window, the
light theme and the smallest window too; the ones in `docs/screenshots` come from there. It needs no display; the
tray's test runs on a private session bus when `dbus-run-session` is installed. `packaging/test.sh` needs bubblewrap
and an X display (an `Xvfb :99` is fine), and no root.

## Differences from the Android app

- The window is laid out for a computer: a sidebar, a table of apps, panels beside lists, right-click menus, keyboard
  shortcuts, a tray icon and a light theme.
- Apps are desktop entries and programs, matched by the program that runs (see above), not Android packages. Scripts,
  AppImages and apps on a shared runtime (Wine, Java, Mono, .NET, a shared Electron) follow the default route, and apps
  that run as one program share its route.
- Direct apps pass through the engine and leave directly; Android leaves them out of the VPN.
- Backup files use the Android app's format and encryption, but hold Linux's own app choices, so neither app restores the
  other's.
- *Block* has no switch to block the local network too: Linux reaches the networks the computer is directly on around the
  engine, so such a switch couldn't do what it says.
- With Direct as the default route, connections from containers and virtual machines are not refused, though no program
  here is behind them: they keep the default route, or they would lose the internet.
- Profiles switch by themselves on Wi-Fi and on a cable; there are none for mobile data.
- The list of apps holds what your launcher lists and the programs you add, so it has no hidden system apps to count.
- A restore doesn't check who signed an app: Linux programs have no such signature.
- Updates are looked for on this project's GitHub releases, and only after you say yes.
- What came with a version after 2.8.2 and would change a setup saved by it is off there until you turn it on: your
  tailnet's DNS rules, and websites in the statistics. Proton VPN's third-party server list is on there instead, as such
  a setup already uses it.
- There are no quick-settings tiles, home-screen widget or Share menu: the launcher's actions, the tray and the command
  line do their jobs. What only a phone has, such as its lock screen, permissions and nearby devices, is left out.
- One of your own servers given by a name is reached over IPv4 only; Android reaches it over IPv6 too.
- There is no *Wi-Fi Calling* setting, as a computer makes no such calls.
- A change that starts the connection again opens the tunnel anew, where Android can hand the old one over.
- Android's Always-on and "Block connections without VPN" have no Linux counterpart. unbraid can start at login.
- QR codes are read from a picture or screenshot (there is no camera app to take one).
- Files sent to this computer over your tailnet (Taildrop) are also accepted from devices your tailnet's access rules
  allow, a tagged server for example; the Android app takes them from your own devices only.
- Some apps' DNS lookups other than addresses (HTTPS, SVCB, TXT records) go through systemd-resolved, so they follow the
  default route rather than the app's, and a blocked app's names may still be looked up.
- The *Support unbraid* card and the Google Play tip jar are not part of this unofficial version; the link to support its
  creator is in About & support and [below](#credits).

## Privacy

We add no advertising or analytics of our own, and there is no unbraid account. Your setup and provider logins stay in
`~/.local/share/unbraid`, which only you can open, sealed with a key kept in your desktop keyring (or, without one, in a
file only you can read), and are only sent to the service they belong to. The engine never writes the running
configuration to disk. A Tailscale node's keys stay in the engine's own folder, which only root can read, as with
Tailscale's own Linux daemon; so does a file your devices send, until unbraid has saved it in your Downloads folder, or
deleted it after trying for a day.
The list of installed apps is read on your computer so you can assign routes, and it never
leaves it. [PRIVACY.md](PRIVACY.md) lists every service the app connects to, and why.

Routing by program is not a security boundary. A program you run can give itself another program's name, or put
itself in a folder an app runs from, and so take that app's route, Direct included. Android tells apps apart by their
user ID, which they can't change.

On a computer with several users, the connection belongs to the user who started it. While it runs, every user's
programs follow that user's routes, and that user's statistics list their connections too. Another user takes it over
with an administrator's password.

For a bug report, *Copy a report* (Settings, About & support) or `unbraid report` gives a text with your versions, the
providers and countries your routes use, which routes have no tunnel or failed their last exit check, a few settings and
counts. It holds no keys, accounts, addresses, app names or names you typed, and unbraid sends it nowhere: paste it
where you want it.

To report a security problem, see [SECURITY.md](SECURITY.md).

## Credits

unbraid was created by [Quiet Crafts](https://unbraid.app). This Linux version is based on their
[Android app](https://github.com/Quiet-Crafts/unbraid): its design, its features and most of its code are theirs. If you
find it useful, you can support its creator at [unbraid.app/donate](https://unbraid.app/donate/).

It is a modified version of [unbraid](https://github.com/Quiet-Crafts/unbraid) 3.9.3, changed in November and December
2026 to run on Linux, and keeps the original's licence and its notice below: the GNU General Public License, version 3
or later.

## Licence

unbraid is free software under the GNU General Public License, version 3 or (at your option) any later version. See
[LICENSE](LICENSE). sing-box, which the engine is built on, is under the GPL as well. Each release has the engine's
complete source attached, with every Go module it is built with.

unbraid includes or downloads work by other people under their own licences. [THIRD-PARTY.md](THIRD-PARTY.md) lists
them, and the full texts ship inside the app (Settings, Licences; generated by `engine/notices.sh` from the Go modules
that are actually linked).

unbraid is an independent project and isn't affiliated with or endorsed by the VPN providers named here, Tailscale,
Fortinet or SagerNet. Product names belong to their owners.
