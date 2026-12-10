"""Run a Shodan exposure scan in the foreground: manage.py shodan_scan"""

import logging

from django.core.management.base import BaseCommand

from netbox_shodan.scan import run_scan


class Command(BaseCommand):
    help = "Look up every configured public address in Shodan and store the snapshot"

    def handle(self, *args, **options):
        log = logging.getLogger("netbox_shodan.scan")
        log.setLevel(logging.INFO)
        if not log.handlers:
            log.addHandler(logging.StreamHandler(self.stdout))
        summary = run_scan(log=log)
        self.stdout.write(
            f"{summary['exposed']} exposed of {summary['checked']} via {summary['source']}, "
            f"{len(summary['changes'])} changes, complete={summary['complete']}"
        )
