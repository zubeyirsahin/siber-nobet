# Siber Nöbet

A lightweight C# (.NET) console tool (with a Turkish interface) that monitors the local default gateway's IPv4 and MAC address to provide early warnings against potential **ARP Spoofing (MitM)** attempts on shared Wi-Fi networks.

In the initial prototype, I used `cmd.exe` and `arp -a`. After reviewing the code from a security perspective, I eliminated external process execution to avoid command injection/spoofing risks and parsing issues on Turkish Windows/IPv6 environments, refactoring the tool to use native Windows APIs (`NetworkInterface` and `iphlpapi.dll` -> `SendARP`).

## Features
* **Gateway Monitoring:** Periodically checks the default gateway's IPv4 and MAC address every 5 seconds.
* **Safe Manual Confirmation (`R` Key):** Instead of automatically trusting network changes, the tool prompts the user with visual warnings. Only the specific IP/MAC pair currently displayed on screen can be confirmed with the `R` key (preventing accidental early key presses).
* **Alerts & Logging:** Triggers audio (beep) and color-coded console alerts on suspicious MAC changes, and logs events with timestamps to `siber_nobet.log`.
* **No Shell Commands:** Operates directly through the `SendARP` Windows API without calling `cmd.exe` or `arp -a`.

## What It Detects / Limitations
This tool is an **early-warning proof-of-concept (PoC)**, not a guaranteed defense.

* **Detects:**
  * Changes in the default gateway IP address while running (network switch / redirection).
  * Changes in the gateway MAC address on the same network (basic ARP spoofing indicator).
* **Limitations (Does Not Detect):**
  * **TOFU (Trust On First Use):** If an attack is already active when the program starts, the attacker's MAC address will be accepted as the baseline.
  * **MAC Spoofing:** Attacks where the attacker clones the legitimate gateway's MAC address.
  * **Rogue AP / Evil Twin** and **IPv6 spoofing** attacks.

## Future Roadmap (Small Business Vision)
To overcome the TOFU limitation and the friction of installing software on every customer's device, the next phase aims to adapt this concept into a simple guest Wi-Fi monitoring tool for **small cafes, hostels, and boutique hotels**:
* Inventory tracking of authorized modem/AP MAC addresses owned by the business.
* Rogue DHCP and Evil Twin (fake Wi-Fi) detection.
* Privacy-first monitoring focused strictly on network infrastructure rather than storing customer personal data (KVKK/GDPR compliance).

## Screenshot
![Siber Nöbet running](screenshot-normal.png)
![Siber Nöbet alert](screenshot-alert.png)
