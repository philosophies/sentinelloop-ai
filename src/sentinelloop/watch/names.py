"""Decide whether a security notice names an installed app that the catalogue does not know.

A notice gives a vendor and a product. An app gives a name and, on Windows, a publisher. A match needs both to agree,
because product names such as "Core" or "Desktop" mean nothing alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Words that do not tell companies or products apart.
_COMPANY = frozenset(
    [
        "the",
        "inc",
        "llc",
        "ltd",
        "limited",
        "corp",
        "corporation",
        "co",
        "company",
        "gmbh",
        "ag",
        "sa",
        "bv",
        "software",
        "technologies",
        "technology",
        "systems",
        "networks",
        "group",
        "foundation",
        "labs",
        "project",
        "platforms",
        "international",
    ]
)
_VAGUE = frozenset(
    [
        "core",
        "server",
        "desktop",
        "client",
        "agent",
        "web",
        "app",
        "application",
        "applications",
        "platform",
        "tools",
        "tool",
        "portal",
        "manager",
        "service",
        "services",
        "suite",
        "product",
        "products",
        "system",
        "software",
        "plugin",
        "docs",
        "workspace",
        "workstation",
        "professional",
        "enterprise",
        "studio",
        "cloud",
        "center",
        "control",
        "framework",
        "gateway",
        "api",
        "sdk",
        "cms",
        "driver",
        "drivers",
    ]
)
# Makers of so many apps that a notice about "Microsoft Microsoft" says nothing useful.
_BROAD = frozenset({"microsoft", "google", "apple", "adobe", "oracle", "cisco", "ibm", "vmware", "dell", "hp", "linux"})


def words(text: str) -> tuple[str, ...]:
    return tuple(re.findall(r"[^\W_]+", re.sub(r"\([^)]*\)", " ", text.lower())))


def company(text: str) -> tuple[str, ...]:
    found = words(text)
    return tuple(word for word in found if word not in _COMPANY) or found


def _is_vague(product: tuple[str, ...]) -> bool:
    return all(word in _VAGUE or word.isdigit() for word in product)


def _without(prefix: tuple[str, ...], full: tuple[str, ...]) -> tuple[str, ...]:
    return full[len(prefix) :] if prefix and full[: len(prefix)] == prefix else full


@dataclass(frozen=True)
class App:
    """An installed app, prepared for comparing."""

    name: str
    publisher: str
    linux: bool

    def prepared(self) -> tuple[str, tuple[str, ...], tuple[str, ...], bool]:
        return self.name.lower(), words(self.name), company(self.publisher) if self.publisher else (), self.linux


class NoticeName:
    """The vendor and products one notice names."""

    def __init__(self, vendor: str, product: str) -> None:
        self._vendor = company(vendor)
        plain = re.sub(r"\([^)]*\)", " ", product)
        parts = [words(part) for part in re.split(r",|/|;|\band\b|\bor\b", plain)]
        self._any_product = words(product) == ("multiple", "products")
        # "Acronis Backup" by Acronis is "backup". A product named like its vendor stays empty.
        products = [_without(self._vendor, part) for part in parts if part] if not self._any_product else []
        self._products = [part for part in products if part or self._vendor[:1] not in {(name,) for name in _BROAD}]
        # Linux packages carry no vendor, so the whole name must agree.
        self._packages = {"-".join((*self._vendor, *part)) for part in self._products}
        self._packages |= {"-".join(part) for part in self._products if part and not _is_vague(part)}

    def names(self, app: tuple[str, tuple[str, ...], tuple[str, ...], bool]) -> bool:
        lower, name, publisher, linux = app
        if not self._vendor or not name:
            return False
        if linux:
            return self._names_package(lower)
        named_by_vendor = name[: len(self._vendor)] == self._vendor
        published = publisher[: len(self._vendor)] == self._vendor
        if self._any_product:
            return published or named_by_vendor
        rest = _without(self._vendor, name)
        for product in self._products:
            if not product:
                if named_by_vendor and (published or not publisher or rest == () or rest[0].isdigit()):
                    return True
            elif rest[: len(product)] == product:
                vague = _is_vague(product)
                if named_by_vendor or (published and not vague):
                    return True
                if not publisher and not vague and rest == product:  # macOS gives no publisher.
                    return True
        return False

    def _names_package(self, package: str) -> bool:
        """`redis7` and `redis-server` are Redis. `redis-tools` is not, because it may be something else."""
        plain = re.sub(r"-(server|client|common|bin|desktop)$", "", package)
        found = {package, plain, re.sub(r"-?[\d.]+$", "", plain)}
        return not found.isdisjoint(self._packages)
