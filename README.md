# Breakwater

A privacy and security check for your Windows computer and your home network, by [Hard Keel](https://hardkeel.com).

Breakwater works alongside Microsoft Defender. Defender looks for known malware; Breakwater looks at how the computer and the network around it are set up, and at what's watching or listening. It explains each finding in plain English and changes only what you approve. Every check is free. Paying is optional and never unlocks a check.

The source is available and open to review, so anyone can confirm exactly what Breakwater reads, what it keeps and what it sends.

## What it checks

- **This computer:** drive encryption, firewall, Windows support and updates, virus protection, Remote Desktop and other ways in, remote-control software, certificates that can read secure traffic, Wi-Fi security, VPN, who answers your site lookups, startup programs and keyloggers, and Windows' tracking settings.
- **Browsers:** which browser is your default, whether each one has an ad and tracker blocker, and Firefox's tracking protection level.
- **Watching now:** which programs are using the camera and microphone, and which are listening on the network, with a closer look at any that seem out of place.
- **Your home network (only after you say it's yours):** devices with open doors, factory passwords, admin pages over plain web, old encryption, signs of someone in the middle, and smart devices sharing a network with your computers.
- **Habits and passwords:** a short checkup and one tip at a time, worked out on this computer and never shared.

## How it works

Breakwater sits in the system tray and checks once a day. The tray icon is a light: green when nothing needs you, yellow when something is worth a look, red when something needs fixing now.

The window has three pages. Home says what needs you first. Results gives one grade in three parts (this computer, the home network, and habits and passwords) and names what pulls each one down. Watching now shows what is using the camera, the microphone and the network. Each finding says what it means and how to fix it. Where Windows allows, a fix button makes the change after you approve it and can undo it.

## Threat data

The names, fingerprints and dates the checks look for live in `threats/threats.json`. Newer copies are signed by Hard Keel and used only when the signature checks out.

Breakwater installs for everyone on the computer, in `C:\Program Files\Hard Keel\Breakwater`, and installing it takes administrator approval. Updates come through one Windows task, `\Hard Keel\Breakwater update`, that runs as the system account. It installs only a release whose update file carries both of Hard Keel's signatures, downloads it into a folder only administrators can change, checks it again just before it runs, and waits until nobody is using Breakwater. Signed-in people can start the task but not change it. Turning automatic updates off in Settings turns the task off. The code is in `engine/machine-update.mjs` and `build/update-task.ps1`.

Breakwater shares anonymized threat data unless you turn it off. The first screen says so, and Settings shows exactly what goes: which checks fired, counted in bands; what kinds and makers of devices are on home networks; and, for programs Breakwater flagged, the program's fingerprint and the servers it reached. A report never includes a device or network name, your files or your name, and its token changes every day, so one day's reports can't be tied to the next. Like any connection, sending a report shows Hard Keel's server the computer's internet address; Hard Keel doesn't record it or attach it to the threat data. The allow-list is in `engine/telemetry.mjs`. Only totals across everyone are ever shared beyond Hard Keel.

## Build from source

```
npm install
npm start          # run from source
npm run dist:win   # Windows installer for the whole computer (on Windows, or Linux with wine)
```

## Contributing and security

Bug reports and ideas are welcome. Hard Keel doesn't accept code from outside the team; see [CONTRIBUTING.md](CONTRIBUTING.md). Report a security problem privately, as [SECURITY.md](SECURITY.md) explains.

## License

Source available under the PolyForm Shield License 1.0.0. You may read, build, change and use Breakwater, at work too. You may not use it, or something built from it, to compete with Hard Keel. See [LICENSE.md](LICENSE.md) and [NOTICE](NOTICE).

Copyright 2026 Hard Keel (https://hardkeel.com)
