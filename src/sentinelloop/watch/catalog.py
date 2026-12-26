"""The apps and online services the watch knows, and how to recognise them.

These get exact patterns. All other installed apps are compared by name in `names`. `exploited` names the product as CISA
writes it: (vendor, pattern for the whole product name).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    """One app or system part."""

    name: str
    apps: str = ""  # Start of the app's name on Windows or macOS.
    packages: str = ""  # Whole Linux package name.
    exploited: tuple[tuple[str, str], ...] = ()
    service: str = ""  # The online service it depends on.
    family: str = ""  # Every computer with this operating system has it.

    def matches(self, app_name: str, os_family: str) -> bool:
        if os_family == "linux":
            return bool(self.packages and re.fullmatch(self.packages, app_name, re.I))
        return bool(self.apps and re.match(rf"(?:{self.apps})(?!\w)", app_name, re.I))

    def named_by(self, vendor: str, product: str) -> bool:
        return any(vendor.lower() == v.lower() and re.fullmatch(p, product, re.I) for v, p in self.exploited)


@dataclass(frozen=True)
class Service:
    """One online service with a status page that a program can read."""

    name: str
    url: str  # The page for people.
    feed: str
    format: str  # Which parser in `sources` reads the feed.


def _statuspage(name: str, url: str) -> Service:
    return Service(name, url, f"{url}/api/v2/summary.json", "statuspage")


SERVICES: dict[str, Service] = {
    "1password": _statuspage("1Password", "https://status.1password.com"),
    "azure": Service(
        "Microsoft Azure",
        "https://azure.status.microsoft/en-us/status",
        "https://azure.status.microsoft/en-us/status/feed/",
        "azure",
    ),
    "box": _statuspage("Box", "https://status.box.com"),
    "claude": _statuspage("Claude", "https://status.claude.com"),
    "cloudflare": _statuspage("Cloudflare", "https://www.cloudflarestatus.com"),
    "confluence": _statuspage("Confluence", "https://confluence.status.atlassian.com"),
    "discord": _statuspage("Discord", "https://discordstatus.com"),
    "dropbox": _statuspage("Dropbox", "https://status.dropbox.com"),
    "figma": _statuspage("Figma", "https://status.figma.com"),
    "github": _statuspage("GitHub", "https://www.githubstatus.com"),
    "google_cloud": Service(
        "Google Cloud", "https://status.cloud.google.com", "https://status.cloud.google.com/incidents.json", "google"
    ),
    "google_workspace": Service(
        "Google Workspace",
        "https://www.google.com/appsstatus/dashboard",
        "https://www.google.com/appsstatus/dashboard/incidents.json",
        "google",
    ),
    "jira": _statuspage("Jira", "https://jira-software.status.atlassian.com"),
    # The summary of this page leaves out incidents, so the full list is read.
    "openai": Service(
        "OpenAI", "https://status.openai.com", "https://status.openai.com/api/v2/incidents.json", "statuspage"
    ),
    "slack": Service("Slack", "https://slack-status.com", "https://slack-status.com/api/v2.0.0/current", "slack"),
    "trello": _statuspage("Trello", "https://trello.status.atlassian.com"),
}

_CHROMIUM = (("Google", r"Chromium.*|Chrome.*|Skia|Dawn"),)
_WINDOWS_PARTS = r"Windows|Windows (?!Server Update).*|Win32k|WinVerifyTrust function|DWM Core Library|DirectX|SmartScreen Prompt|Streaming Service|Internet Key Exchange.*"

PRODUCTS: dict[str, Product] = {
    # Operating systems
    "windows": Product("Windows", family="windows", exploited=(("Microsoft", _WINDOWS_PARTS),)),
    "macos": Product("macOS", family="macos", exploited=(("Apple", r"macOS.*|.*and macOS|Multiple Products"),)),
    "linux_kernel": Product("Linux kernel", packages="linux-kernel", exploited=(("Linux", r"Kernel|Linux Kernel"),)),
    # Browsers and mail
    "chrome": Product("Google Chrome", r"Google Chrome", r"google-chrome-.*|chromium(-browser)?", _CHROMIUM),
    "edge": Product(
        "Microsoft Edge", r"Microsoft Edge(?! (WebView|Update))", r"microsoft-edge-.*",
        (*_CHROMIUM, ("Microsoft", r"Edge.*|.*and Edge")),
    ),
    "firefox": Product(
        "Mozilla Firefox", r"(Mozilla )?Firefox", r"firefox(-esr)?", (("Mozilla", r"Firefox.*|Multiple Products"),)
    ),
    "thunderbird": Product(
        "Mozilla Thunderbird", r"(Mozilla )?Thunderbird", r"thunderbird",
        (("Mozilla", r".*Thunderbird.*|Multiple Products"),),
    ),
    # Office work
    "office": Product(
        "Microsoft Office",
        r"Microsoft 365|Microsoft Office|Microsoft (Word|Excel|Outlook|PowerPoint)",
        exploited=(("Microsoft", r"Office|Office Outlook|Office and WordPad|Excel|Word|Outlook|PowerPoint|Publisher|Visual Basic for Applications.*"),),
    ),
    "acrobat": Product("Adobe Acrobat", r"Adobe Acrobat|Adobe Reader", exploited=(("Adobe", r"Acrobat.*|Reader.*"),)),
    "wps_office": Product("WPS Office", r"WPS Office", r"wps-office", (("Kingsoft", r"WPS Office"),)),
    "whatsapp": Product("WhatsApp", r"WhatsApp(Desktop)?", exploited=(("Meta Platforms", r"WhatsApp"),)),
    # Online services with an app
    "1password": Product("1Password", r"1Password", r"1password(-cli)?", service="1password"),
    "box": Product("Box", r"Box( Drive| Tools|$)", service="box"),
    "chatgpt": Product("ChatGPT", r"ChatGPT", service="openai"),
    "claude": Product("Claude", r"Claude", r"claude(-desktop)?", service="claude"),
    "cloudflare_warp": Product("Cloudflare WARP", r"Cloudflare (WARP|One)", r"cloudflare-warp|cloudflared", service="cloudflare"),
    "discord": Product("Discord", r"Discord", r"discord", service="discord"),
    "dropbox": Product("Dropbox", r"Dropbox(?! Update)", r"dropbox|nautilus-dropbox", service="dropbox"),
    "figma": Product("Figma", r"Figma", service="figma"),
    "github": Product("GitHub apps", r"GitHub (Desktop|CLI)", r"gh|github-desktop", service="github"),
    "google_drive": Product("Google Drive", r"Google Drive", service="google_workspace"),
    "slack": Product("Slack", r"Slack", r"slack(-desktop)?", service="slack"),
    "trello": Product("Trello", r"Trello", service="trello"),
    # Tools
    "7zip": Product("7-Zip", r"7-Zip", exploited=(("7-Zip", r"7-Zip"),)),
    "winrar": Product("WinRAR", r"WinRAR", exploited=(("RARLAB", r"WinRAR"),)),
    "notepad_plus_plus": Product("Notepad++", r"Notepad\+\+", exploited=(("Notepad++", r"Notepad\+\+"),)),
    "git": Product("Git", r"Git(?! ?(Hub|Lab|Kraken|Extensions))", r"git", (("Git", r"Git"),)),
    "docker_desktop": Product("Docker Desktop", r"Docker Desktop|Docker$", r"docker-desktop", (("Docker", r"Desktop.*"),)),
    "java": Product("Java", r"Java(\(TM\))? \d|Java SE", exploited=(("Oracle", r"Java (SE|Runtime).*"),)),
    "dotnet": Product(".NET Framework", family="windows", exploited=(("Microsoft", r"\.NET Framework.*"),)),
    "vmware_workstation": Product(
        "VMware Workstation", r"VMware (Workstation|Player|Fusion)", exploited=(("VMware", r".*(Workstation|Fusion).*"),)
    ),
    "vmware_tools": Product(
        "VMware Tools", r"VMware Tools", r"open-vm-tools", (("VMware", r"Tools"), ("Broadcom", r".*VMware Tools.*"))
    ),
    "citrix_workspace": Product(
        "Citrix Workspace", r"Citrix (Workspace|Receiver)", r"icaclient", (("Citrix", r"Workspace.*"),)
    ),
    "teamviewer": Product("TeamViewer", r"TeamViewer", r"teamviewer", (("TeamViewer", r".*"),)),
    "screenconnect": Product(
        "ScreenConnect", r"ScreenConnect|ConnectWise Control", exploited=(("ConnectWise", r"ScreenConnect"),)
    ),
    "apex_one": Product("Trend Micro Apex One", r"Trend Micro Apex One", exploited=(("Trend Micro", r"Apex One.*"),)),
    "acronis": Product("Acronis Backup", r"Acronis (Backup|Cyber)", exploited=(("Acronis", r".*Backup.*|Cyber.*"),)),
    # Servers
    "exchange": Product("Exchange Server", r"Microsoft Exchange Server", exploited=(("Microsoft", r"Exchange Server.*"),)),
    "sharepoint": Product("SharePoint Server", r"Microsoft SharePoint", exploited=(("Microsoft", r".*SharePoint.*"),)),
    "sql_server": Product("SQL Server", r"Microsoft SQL Server \d+( \(64-bit\)|$)", exploited=(("Microsoft", r"SQL Server.*"),)),
    "veeam": Product("Veeam Backup & Replication", r"Veeam Backup & Replication", exploited=(("Veeam", r"Backup & Replication"),)),
    "papercut": Product("PaperCut", r"PaperCut (MF|NG)", exploited=(("PaperCut", r".*"),)),
    "apache": Product(
        "Apache HTTP Server", r"Apache HTTP Server", r"apache2|httpd", (("Apache", r"HTTP Server.*"),)
    ),
    "tomcat": Product("Apache Tomcat", r"Apache Tomcat", r"tomcat\d*", (("Apache", r"Tomcat.*"),)),
    "php": Product("PHP", packages=r"php[\d.]*(-(fpm|cli|common))?", exploited=(("PHP Group", r"PHP"),)),
    "grafana": Product("Grafana", r"Grafana", r"grafana(-enterprise)?", (("Grafana", r"Grafana"), ("Grafana Labs", r"Grafana"))),
    "gitlab": Product("GitLab", packages=r"gitlab-(ce|ee)", exploited=(("GitLab", r".*"),)),
    "jenkins": Product("Jenkins", r"Jenkins", r"jenkins", (("Jenkins", r"Jenkins.*"),)),
    "mongodb": Product("MongoDB", r"MongoDB \d", r"mongodb(-org)?(-server)?", (("MongoDB", r"MongoDB.*"),)),
    "samba": Product("Samba", packages=r"samba", exploited=(("Samba", r"Samba"),)),
    "exim": Product("Exim", packages=r"exim4?(-base)?", exploited=(("Exim", r".*"),)),
    "openssh": Product("OpenSSH", packages=r"openssh-(server|client)", exploited=(("OpenBSD", r"OpenSSH"),)),
    "sudo": Product("Sudo", packages=r"sudo", exploited=(("Sudo", r"Sudo"),)),
    "bash": Product("Bash", packages=r"bash", exploited=(("GNU", r".*Bash.*"),)),
}  # fmt: skip


def products_on(apps: list[dict[str, str]], os_family: str) -> dict[str, str]:
    """Return the known products on one computer, with the installed version where there is one."""
    found = {key: "" for key, product in PRODUCTS.items() if product.family == os_family}
    for app in apps:
        for key, product in PRODUCTS.items():
            if key not in found and product.matches(app["name"], os_family):
                found[key] = app["version"]
    return found
