# Zonely Web and Game Firewall

Place a reverse proxy in front of your site and review traffic in Zonely. The optional Minecraft Java gateway forwards game connections to a separate backend. The package includes a Spigot plugin for forwarding player addresses.

[Windows ZIP](https://github.com/zonely-gen-tr/Zonely-WAF/releases/latest/download/Zonely-WAF-Windows.zip) · [Linux ZIP](https://github.com/zonely-gen-tr/Zonely-WAF/releases/latest/download/Zonely-WAF-Linux.zip) · [Checksums](SHA256SUMS.txt)

## Before you start

Use Docker Engine with Compose v2 on Linux or Docker Desktop in Linux container mode on Windows 10 or 11. On Windows Server, run the Linux installer inside a Linux VM.

Reserve TCP ports 80 and 443 for this installation. If another service already uses them, plan a separate host or a shared reverse proxy. Use a dedicated host. Set `origin` to the public IPv4 address of your HTTPS backend. Route `waf.example.com` to the proxy. For Minecraft, review the [game gateway instructions](real-ip/SETUP.txt) before setting `game_origin`.

## Installation

1. Download the archive for your operating system and extract it outside the public web directory.
2. Set `site` in `setup.json` to your actual domain, such as `example.com`. Omit the scheme, path and www prefix. Replace the example domain in the DNS instructions above with your domain.
3. On Windows, launch `Setup-Windows.cmd`. On Linux, run `bash setup-linux.sh` from the extracted directory.
4. In the firewall settings, enter `waf` and `waf_key` from `panel.json`. Check the connection, then save.

## Check your installation

Check the origin first. Switch the site and www DNS records to the proxy when ready. Verify a normal page load and check the traffic log. Restrict direct backend access to the trusted proxy.

Keep the installation folder private. It contains generated keys and connection settings. Back it up before changing machines or updating the service.

## License

The [Zonely Software License](LICENSE) lets you install and privately customize this project for Zonely sites you operate. Resale, independent redistribution and reuse in unrelated products require written permission. Third-party components keep their own licenses.
