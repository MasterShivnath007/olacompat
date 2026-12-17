# OlaCompat

## Sileo / Zebra source

Add this source: **https://mastershivnath007.github.io/tweaks-repo/**

`sileo://source/https://mastershivnath007.github.io/tweaks-repo/`

Package: `com.shivnath.olacompat` (v0.0.1-1, rootful `iphoneos-arm` only — no `/var/jb`).

## What it does

- Bypasses Ola's TLS certificate pinning by trusting the current server certificates.
- Returns a synthetic HTTP 200 for the retired `GET apps2.olacabs.com/` health probe.
- Jailbreak-detection bypass (patches `IOSSecuritySuite` `amIJailbroken()`).
- No version / iOS spoofing.

## Tested configuration

- Ola 4.9.61 IPA (minOS 14.4, force-installed)
- iPhone 12 mini (iPhone13,1), iOS 14.3 (18C66), Taurine rootful
- Location permission granted
- App-version / iOS spoof must stay OFF for Ola
- Untested on other iOS versions, devices, or Ola versions

## Sponsor

If this tweak helps you, consider sponsoring: https://github.com/sponsors/MasterShivnath007
