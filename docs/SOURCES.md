# Sources

Accessed 2026-12-12.

## Vulnerability record

- NVD, CVE-2026-142748: <https://nvd.nist.gov/vuln/detail/CVE-2026-142748>
  - Published 2026-12-08. CVSS 3.1 9.8, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`.
  - CWE-94. Microsoft is the CNA.
- Microsoft Security Update Guide:
  <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748>
  - Microsoft marked exploitation as observed and published revision 2.1 on
    2026-12-09. The advisory says the flaw is in the ASP.NET runtime
    compilation pipeline and that .NET 5+ / .NET Core are not affected.
- Microsoft .NET Framework release notes, 2026-12-08:
  <https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update>
- CISA Known Exploited Vulnerabilities catalog:
  <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
  - Added 2026-12-09, due 2026-12-12, known ransomware campaign use.

## Affected and fixed builds

The advisory covers ASP.NET Framework on IIS with .NET Framework 3.5 and
4.6.2 through 4.8.1. .NET 5+ and .NET Core are not affected.

The December 2026 cumulative updates list these fixed builds:

- .NET Framework 4.8.1: `4.8.9366.0`
- .NET Framework 4.8: `4.8.4813.0`
- .NET Framework 4.6.2 through 4.7.2: `4.7.4152.0`
- .NET Framework 3.5: `2.0.50727.8990`, `2.0.50727.9077`, or
  `2.0.50727.9192`, depending on the Windows release

Build numbers are taken from the release notes linked above. Confirm the
applicable build for each operating system on the Microsoft pages before using
this list for patch verification. A restart is required after the update.

## Technical analysis

- Searchlight Cyber, "NemesIIS: The Path to RCE in Microsoft IIS":
  <https://www.slcyber.io/research/nemesiis-writeup>
- Huntress, "Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers":
  <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet>
- Sophos, "NemesIIS exploitation targets ASP.NET machine keys":
  <https://sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys>
- Threatray, NemesIIS payload analysis:
  <https://github.com/threatray/threat-research/tree/main/2026-12-11-NemesIIS>
- Field Effect, "NemesIIS: How the campaign evolved":
  <https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved>
- Cisco Talos, "CVE-2026-142748 (NemesIIS) and CVE-2026-145705 (IIS2Bleed)":
  <https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/>
- Aikido, "NemesIIS":
  <https://www.aikido.dev/blog/nemesiis>

## Audited repositories

- <https://github.com/AabyssZG/NemesIIS-CVE-2026-142748>
- <https://github.com/dinosn/CVE-2026-142748>
- <https://github.com/ynsmroztas/IISniper>
- <https://github.com/bdziyi/CVE-2026-142748>
- <https://github.com/ahmedeaygoren/NemesIIS-RCE-PoC>
- <https://github.com/amartinsec/CVE-2026-142748-NemesIIS-POC>
- <https://github.com/um3b0shi/nemesiis-shell>

Star counts in the audit files are a snapshot taken on 2026-12-12. They are
context, not a quality signal.
