# p2-middleware-fork — PS3 Co-op Over the Internet (v0.3.0)

**Play Portal 2 co-op on your PS3 with a friend on their PS3 in another house — no port forwarding, no router wizardry.** Each of you runs a small program (the "middleware") on the PC sitting next to your console. The two programs find each other over the Internet and carry the game traffic between your PS3s, encrypted, as if the consoles were in the same room.

**New in v0.3.0:** the direct PS3-to-PS3 gameplay tunnel with **automatic pairing** (in LAN) and over Internet. Two consoles in different homes, on different networks, each behind its own PC — one Linux (with or without a VPN), one Windows — connect through the two middlewares. Validated end-to-end: a full co-op session between consoles hundreds of kilometers apart. Gameplay kicks may still occur during chapter transitions!

> Ready-made programs for **Linux and Windows 11** are on this repository's **Releases** page — no building, no compiling. The .zip archives includes three required files (`p2-middleware`, `p2-bridge` and `p2-route`); keep them in the same folder.

---
---

## ⚠️ KNOWN BUGS:

- POTENTIAL WINDOWS BUG (v0.3.0): Run the middleware in the terminal if Steam sign-in does not work!
- Local split-screen co-op progress might get reset when using the middleware online. **Make backups of your save files!** Workaround by playing in one continuous session
- Possible game kick at chapter transitions
- (v0.3.0) Experimental Steam Cloud save sync

---

# Quick Start Guide

## What you need

- Two players, each with: a PS3 with Portal 2, a PC on the **same home network** as the PS3, and the friend's contact.
- The middleware download for your PC's system (**Releases** page → latest → Linux .zip archive or Windows .zip archive).
- On each PC: the ability to run things as administrator (Windows) or know the `sudo` password (Linux).
- Steam account and the free Steam mobile app on your phone (used once to approve the PS3's Steam sign-in).
- Optional: a VPN service (set to **Moderate NAT / NAT 2** in its settings).

Do every step on **BOTH computers** before moving on to the next step.

---

## Step 1 — Download the program (both players)

1. Go to the repository's **Releases** page on GitHub.
2. Under the newest release, download the file for your PC's system:
   - **Windows users:** the `.zip` with the Windows program (three `.exe` files).
   - **Linux users:** the archive with the Linux files — it contains **`p2-middleware`**, **`p2-bridge`** and **`p2-route`**. They must sit in the same folder.
3. Extract it into its own folder (for example `p2-middleware` on the Desktop). Done — that's the whole installation.

---

## Step 2 — Give your PS3 a permanent address (both players, once)

So the setup never breaks when the PS3 restarts, tell your router to always hand your PS3 the same address. This is called a *DHCP reservation*: open your router's admin page (usually `http://192.168.0.1` or `http://10.0.0.1`), find your PS3 in the list of devices, and set it to "reserve" / "static". Any address is fine — note down which one it gets (it looks like `192.168.0.242` or `10.0.0.182`).

**Optionally**, set the IP address of your PS3 manually in the PS3 Network Settings -> IP Address Settings

---

## Step 3 — Point your PS3's router setting at your PC (both players, once)

This tells your PS3 to send its network traffic through your PC — which is what lets the middleware catch it.

On the PS3: **Settings → Network Settings → Internet Connection Settings → Custom**, and set:

| Setting | What to enter |
|---|---|
| IP Address | Manual — the reserved address from Step 2 (e.g. `192.168.0.242`) |
| **Default Router** | **Your PC's LAN address** (e.g. `192.168.0.33`) — *not* the actual router |
| DNS | Can remain the router (e.g. `192.168.0.1`) or `1.1.1.1` |
| Everything else | Defaults are fine |

⚠️ While your PS3 is set up this way, it needs the PC (and the middleware) running to reach the Internet. After a gaming session you can set the Default Router back to the real router to let the PS3 go online on its own again.

⚠️ Linux: if your PS3 can't connect to the Internet, you have to enable forwarding on your PC.

Run `sudo sysctl -w net.ipv4.ip_forward=1`

Additionally, if you are using a VPN app, run the following command with `<ps3-ip>` set as your private PS3 IP, and `<vpn-interface>` set as the interface name of the running VPN.

Run `sudo iptables -t nat -A POSTROUTING -s <ps3-ip> -o <vpn-interface> -j MASQUERADE`


---

## Step 4 — Connect your VPN, if you use one (optional)

Turn your VPN on before starting the middleware (Enable **Moderate NAT** or **NAT 2** in its settings — it's one checkbox). The workflow detects the tunnel automatically and applies a bypass so the PS3 and Steam traffic flow around it; without a tunnel it sets up the plain relay. Either way works.

---

## Step 5 — Start the program (both players)

**On Linux** — open a terminal in the program's folder and run:

```bash
sudo ./p2-middleware
```

**On Windows** — right-click the program's icon and choose **Run as administrator**. **POTENTIAL WINDOWS BUG**: Run the middleware in the terminal if Steam sign-in does not work!

**First time signing into Steam from the PS3:** the window (or terminal) shows a **QR code** (on the terminal it's drawn as blocky ASCII art). Open the **Steam mobile app** on your phone, tap the shield/Steam Guard icon → *Scan a QR code*, and point it at your screen. Approved — the PS3 is now signed into Steam through the middleware.

A stream of log lines follows — that's normal. You're watching for these good signs:

The Steam sign-in approving (above) and the bridge starting.

---

## Step 6 — Play!

1. Launch **Portal 2** on both PS3s.
2. Start co-op: one of you creates and hosts the session, the other joins via game invite.
3. The session survives the first minute → you're in. Enjoy Portal 2 co-op across the country.

---

## Step 7 — When you're done

Press **Ctrl-C** in the terminal (or close the Windows window). Everything tears itself down cleanly — routes, policy rules, SNAT, firewall rules, MSS clamps, and the `ip_forward` setting are all restored.

If you want your PS3 back online on its own afterwards, set its **Default Router** back to your real router (undo Step 3). The golden rule:

| PS3 Default Router | Program | Result |
|---|---|---|
| PC's LAN IP | running | ✅ co-op works |
| real router | closed | PS3 online normally, no co-op |
| PC's LAN IP | closed | ⚠️ PS3 has no Internet — start the program or undo Step 3 |
| real router | running | bridge up, but it sees no console traffic |

---

## Troubleshooting — symptom → what to do

| What you see | What it means | What to do |
|---|---|---|
| No `tunnel_keepalive_in` after a minute | Programs can't reach each other | Recheck `wire_peer` on both sides (Step 8 rule 1); run the Step 10 test; partner's UDP 27050 blocked? |
| `tunnel_peer_config_stale` | Wrong address typed in settings | Copy the hint the log prints into `wire_peer`, restart |
| `tunnel_alias_absent` | Program didn't get admin rights | Close it, run again as administrator / with `sudo` |
| Steam QR code never appears | Sign-in flow didn't start | Make sure the PS3's Default Router points at the PC (Step 3) and the program is running; retry from the PS3 |
| Co-op menu loads, then session dies during "checking connection" | One PC runs an old version | Re-download **both** PCs from the latest Release (dual-port tunnel needs v0.2.0+ on both sides) |
| Connects, then drops after ~4 minutes | Network mapping went stale | Keep the program running; check VPN stability |
| Log shows `tunnel_stun_rejected` code 430 | The game's session ticket expired | Restart the **game** on both PS3s (programs can stay running) |
| PS3 has no Internet at all | Program closed while PS3 still points at the PC | Either start the program, or restore the PS3's Default Router (Step 12's table) |

---

## Known limitations

- At least one side's wire port (27050/UDP) must be reachable from the Internet — a VPN with Moderate NAT or a forwarded port satisfies this.
- `advertised_port` semantics: only a NAT-PMP-verified value is trustworthy; the verification gate intentionally refuses unverified pins.
- The binary requires `p2-bridge` in the same folder — the middleware spawns it.

## Acknowledgements

- **[iowngamesibought](https://github.com/iowngamesibought/p2-middleware)** — for the foundation work this project builds on: the upstream p2-middleware. The v0.3.0 tunnel stands on that groundwork.
- **SecureSaucer33** — resilient, endlessly patient live-testing partner throughout the PS3↔PS3 tunnel feature development. Across dozens of test runs, late-night log captures, and packet dumps from two different networks, the tuple-fidelity defect behind the final fix was found and verified because someone kept showing up, re-running, and capturing one more time. Co-op was a two-person effort in every sense.

## Attribution

Built for private use connecting two consoles over the Internet. Sony, PlayStation, and PS3 are trademarks of Sony Interactive Entertainment; Valve and Steam are trademarks of Valve Corporation; Portal 2 is a trademark of Valve Corporation. This project is not affiliated with or endorsed by either.
