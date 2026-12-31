# Privacy

unbraid for Linux collects nothing for us. It has no analytics, advertising, crash reports or account, and it sends
nothing to this project or to Quiet Crafts, who made the Android app it is based on. This page lists everything the app
connects to, and why.

## On your computer

- Your setup and provider logins are kept in `~/.local/share/unbraid`, which only you can open, sealed with a key kept
  in your desktop keyring (or, without one, in a file only you can read).
- Signing out deletes a login. If the provider didn't release this computer's device, the login stays sealed there only
  to try that again. It is deleted once the device is released, you dismiss the notice about it, or unbraid gives up:
  after six tries, or a failed one two weeks after you signed out.
- The engine never writes the running configuration to disk. A Tailscale node's keys, and a file your devices send
  until unbraid has saved it in your Downloads folder, stay in the engine's own folder, which only root can read. A file
  that can't be saved for 24 hours is deleted the next time unbraid is connected with Tailscale on. While it waits, its
  name and when it arrived are noted in unbraid's own folder, which only you can open.
- Your NetBird key is sealed with your logins, and so is a setup key until the server has accepted it. unbraid also keeps
  the last list of your NetBird network's devices and networks in its own folder. Signing out deletes them.
- The list of installed apps is read on your computer, so you can assign routes, and never leaves it.
- The names of the Wi-Fi networks you give a profile of their own, or trust, are kept with your setup. The name of the
  Wi-Fi you're on is read from NetworkManager on this computer: it is not kept unless you add it, not written to a log,
  and never sent anywhere.
- Statistics, when you turn them on, and speed test results are kept only on your computer. They hold how much data
  each app moved, and each website you gave a route of its own; nothing else of where you browse. A speed test is kept
  with the server or node address it went through, when that is known. If you turned them on in version 2.8.2, which left
  websites out, none is recorded until you answer yes when Stats asks. *Websites* in Settings, Statistics, turns that
  off or on.
- A backup file (Settings, Backup and restore, or `unbraid backup`) is written only where you choose, locked with your
  passphrase, and unbraid sends it nowhere. It holds your setup, with the apps and the websites you gave a route and the
  Wi-Fi names that have a profile of their own; your own servers' keys and passwords only if you include them. Provider,
  Tailscale and NetBird sign-ins, trusted Wi-Fi names and statistics are never in it.
- *Copy a report* (Settings, About & support) and `unbraid report` only give you a text to paste where you choose;
  unbraid sends it nowhere. It names the versions of unbraid and your system, your desktop, the providers and countries
  of your routes, which of them have no tunnel or failed their last exit check, a few settings and counts. It holds no
  keys, accounts, addresses, app names, websites or names you typed.

## What it connects to

- **Your VPN servers:** the provider servers your routes use, or your own WireGuard, OpenVPN, Shadowsocks or FortiGate
  servers. A FortiGate gets your login there, and gives the DNS servers that its route's apps then ask. A SOCKS5 proxy on
  your computer gets the traffic and lookups of what you route through it, and passes them on as its own program does.
  As with any VPN, they carry the traffic of the apps you route through them. When a route goes through another one
  first (*Via*), the first server sees your address and the second server's, and the second sees the first server's
  address instead of yours.
- **Your VPN provider's service**, when you sign in and to fetch its servers. A login only ever goes to its own
  provider.
  - NordVPN: `api.nordvpn.com`, and `downloads.nordcdn.com` for its OpenVPN files.
  - Mullvad: `api.mullvad.net`. When that gives no answer, the same requests go to a fixed address of Mullvad's,
    45.83.223.196, which must prove that it is `api.mullvad.net`.
  - Private Internet Access: `www.privateinternetaccess.com` and `serverlist.piaservers.net`.
  - IVPN: `api.ivpn.net`. It gets a new key for this computer when unbraid connects, once a week or as often as you
    choose.
  - Surfshark: `api.surfshark.com`.
  - Windscribe: `assets.windscribe.com`.
  - AirVPN: `airvpn.org`. With an API key, it is also asked how many connections your account has open, to warn you
    before you go over its limit: each time unbraid starts, its window opens, a login changes or AirVPN's page shows (in
    Settings, or with `unbraid provider show`), and every 25 minutes while the window stays open, or a minute after
    AirVPN gave no usable answer. It is asked too before unbraid switches by itself, for the network you're on, to a
    profile with more AirVPN tunnels, and every minute while the limit holds that switch back. It makes a profile each
    time an OpenVPN route connects, and a new key for this computer's device as often as you choose. It publishes how its
    servers did; when you ask about one (on its route's page in Stats, or with `unbraid provider server`), it learns that
    server's name.
  - Proton VPN: `vpn-api.proton.me`, only if you sign in to Proton for its own server list: when you do, to read your
    plan and the list again while unbraid runs, and when you end it. It gets your username, a proof of your password
    (never the password) and your two-factor code; unbraid keeps only the session, sealed with your logins.
  - ExpressVPN, Surfshark, AirVPN, and Proton VPN while you let it use the third-party list: the server lists that the
    gluetun project publishes on GitHub (`raw.githubusercontent.com`). Nothing about you is sent with these requests.
    With the third-party list off, an account from an earlier version of unbraid still reads it to find the address of the
    server in its own config, until you sign in again with the whole file.
- **Tailscale**, when you turn it on: its control server (Tailscale's own, or your Headscale server), the relay servers
  that the control server names, and your own devices. The control server gets this computer's hostname, which your
  tailnet's devices see as its name. The engine is built without Tailscale's log upload.
  When you let your tailnet's devices reach this computer, the ones its access rules allow can connect to programs here,
  and every program here can see this computer's tailnet address.
- **NetBird**, when you sign in to it: its management server (NetBird's own, or yours), the signal, relay and STUN
  servers that this one names, and your own devices. The browser sign-in opens the page the server gives. The server
  gets this computer's NetBird key, the name you gave it (`unbraid` unless you change it), the versions of NetBird and
  of your system, the computer's model, maker and number of processors, and its network addresses. unbraid leaves out
  its serial number, its hardware ID and its network cards' addresses, and doesn't answer when the server asks about
  files, running programs or certificates. Signing out removes this computer from your NetBird network.
- **Connection checks**, while connected. Through each tunnel, a small STUN query to `stun.l.google.com` or
  `stun.cloudflare.com`, or a TLS handshake with `www.google.com` or `www.cloudflare.com`, shows that the tunnel still
  carries traffic. When every tunnel fails, an HTTPS request to `www.google.com` over your own network, and one to
  `www.cloudflare.com` if that fails, tells whether your network or the servers are down. When both fail and a Mullvad
  route uses *Disguise*, Mullvad's fixed address above is asked.
- **Your exits' addresses**, while Routes is on screen. After a connect, a server change, or when a tunnel answers
  again, one request through each tunnel to Cloudflare's trace page (`www.cloudflare.com` or `one.one.one.one`) shows the
  address the tunnel leaves from. It is never made for Direct.
- **Name lookups:**
  - An app on a VPN route has its names looked up inside that route's tunnel, by the resolver its server or provider
    gives, or else by the one an OpenVPN file names, or else by Quad9 (`9.9.9.9`). When that file also has
    `route-nopull`, the one it names is used instead of the server's. A website you gave a VPN route is looked up that
    way for every app.
  - Apps and websites set to Direct, and the VPN servers' own names, are looked up with your computer's own resolver; a
    website also when an app on a VPN route opens it.
  - A DNS filter you set in unbraid, or your own DNS servers, replaces these where you apply it, except for the domains
    of a route you keep on its VPN's DNS. Of several servers of your own, the next one is asked for a name when the one
    before it can't resolve it, can't be reached or is slow. In the last two cases it is also asked first for up to 30
    seconds, so it sees the other names you look up in that time.
  - A name under one of your *Local names* is looked up by the server you chose for it, through the tunnel you chose,
    and unbraid asks no other. That includes the name of your own DNS filter. One your tailnet's admin set a rule for is
    looked up by the admin's server: through Tailscale when that is on your tailnet, else through your default route.
    *Use your tailnet's rules* turns this second kind off. Rules of your NetBird network work the same way, through
    NetBird, and have a switch of their own. NetBird itself answers the names under its own domains, and those under the
    domain of your own server once you allow it.
  - A name under a domain one of your networks gives (your router's own, a work VPN's) is looked up by that network's
    resolver, through that network, for every app and whatever the filter: no other resolver knows it. Those domains are
    systemd-resolved's for each network, or else the `search` line of `/etc/resolv.conf`, which without one is the
    domain of the computer's own name. A domain of one label never counts, so no network can take a whole top-level
    domain such as `com`. A name you blocked is not looked up there, nor is one of your *Local names*. Neither is one
    you gave a VPN route, except under `local`, `lan`, `home.arpa` and `fritz.box` while *Local network bypasses the
    VPN* is on. All this is for the lookups that reach unbraid. With systemd-resolved, a network that claims a name's
    domain, one label or more, is asked directly, before unbraid sees the lookup: also for a name you blocked, one of
    your *Local names* or one you gave a VPN route.
- **Speed tests**, only when you start one, after you agree to M-Lab's terms. The test uses M-Lab's Locate service
  (`locate.measurementlab.net`) and the M-Lab server it names, through the exit being tested. M-Lab publishes every
  result with the public IP address it sees, which can differ from the server's address you know: see
  [M-Lab's privacy policy](https://www.measurementlab.net/privacy/).
- **Checks for a new version**, only after you turn them on: the welcome asks, or Routes does once, and *Check for
  updates* (Settings, About & support) or `unbraid settings updates off` turns them off again. unbraid then asks GitHub
  (`api.github.com`) for this project's latest release about once a day, or an hour later when GitHub gave no answer. The
  request names only unbraid and its version. It uses your normal connection, not the VPN, so GitHub sees your own IP
  address. Nothing is downloaded or installed.

Each of these services handles what it receives under its own privacy policy.

Links in the app, such as a provider's account page, open in your web browser. *Need a VPN account?* opens a page of
unbraid.app, the Android app's website, whose links to providers may earn Quiet Crafts a commission; unbraid adds nothing
to the address. unbraid downloads nothing else: the introduction film, the fonts and the icons come in the package.

To report a security problem, see [SECURITY.md](SECURITY.md).
