"""Background scan job (interval in minutes; 0 = manual only)."""

from django.conf import settings
from netbox.jobs import JobRunner, system_job

from .scan import run_scan

SCAN_INTERVAL = int(settings.PLUGINS_CONFIG.get("netbox_shodan", {}).get("scan_interval", 1440) or 0)


class ShodanScanJob(JobRunner):
    class Meta:
        name = "Shodan exposure scan"

    def run(self, *args, **kwargs):
        self.job.data = run_scan(log=self.logger)


if SCAN_INTERVAL > 0:
    ShodanScanJob = system_job(interval=SCAN_INTERVAL)(ShodanScanJob)
