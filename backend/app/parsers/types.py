"""Plain data types shared by all parsers. Parsers never touch the database."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Subject:
    """Identifies which computer an observation is about.

    ``self_host`` means "the machine the command ran on"; the pipeline fills in
    identifiers from context (beacon metadata, prompt hostname, ssh target...).
    """

    self_host: bool = False
    hostname: str | None = None
    fqdn: str | None = None
    ips: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    # When False the resolver may only enrich existing computers (e.g. ARP tables).
    may_create: bool = True

    def is_empty(self) -> bool:
        return not (self.hostname or self.fqdn or self.ips or self.macs)


@dataclass
class Observation:
    """A bundle of facts about one computer, produced by one extractor.

    ``facts`` keys understood by the resolver:
      hostname, fqdn, domain, os_name, os_version, os_build, arch, kernel  (scalars)
      addresses: [{ip, mac, interface, netmask, gateway, dns_servers}]
      ports:     [{port, proto, state, service, version}]
      processes: [{pid, ppid, name, user, arch, session, cmdline}]  + process_method
      software:  [{name, version, vendor}]                          + software_method
      extra:     {free-form key: value}
    """

    kind: str
    subject: Subject
    facts: dict[str, Any]
    confidence: int = 50
    summary: str | None = None
    command: str | None = None
    line_no: int | None = None
    ts: datetime | None = None
