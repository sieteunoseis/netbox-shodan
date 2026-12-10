"""Run a Shodan exposure scan in the foreground: manage.py shodan_scan [--domains-only] [--refresh-ct]"""

import logging

from django.core.management.base import BaseCommand

from netbox_shodan.scan import plugin_settings, refresh_domains, run_scan, scope


class Command(BaseCommand):
    help = "Look up every configured public address in Shodan and store the snapshot"

    def add_arguments(self, parser):
        parser.add_argument(
            "--domains-only",
            action="store_true",
            help="Only refresh certificate names and their public DNS for the configured domains (no Shodan sweep)",
        )
        parser.add_argument(
            "--refresh-ct", action="store_true", help="Pull certificate names now even if the last pull is recent"
        )

    def handle(self, *args, **options):
        log = logging.getLogger("netbox_shodan.scan")
        log.setLevel(logging.INFO)
        if not log.handlers:
            log.addHandler(logging.StreamHandler(self.stdout))
        if options["domains_only"]:
            conf = plugin_settings()
            result = refresh_domains(conf, scope(conf), log=log, force_ct=options["refresh_ct"])
            if not result:
                self.stdout.write("No domains configured")
            for domain, entry in (result or {}).get("domains", {}).items():
                self.stdout.write(f"{domain}: {len(entry['names'])} names, {entry['counts']}")
            return
        summary = run_scan(log=log, force_ct=options["refresh_ct"])
        self.stdout.write(
            f"{summary['exposed']} exposed of {summary['checked']} via {summary['source']}, "
            f"{len(summary['changes'])} changes, complete={summary['complete']}"
        )
