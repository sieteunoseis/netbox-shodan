"""Background scan job (interval in minutes; 0 = manual only)."""

from django.conf import settings
from netbox.jobs import JobRunner, system_job

from .scan import run_scan

_CONF = settings.PLUGINS_CONFIG.get("netbox_shodan", {})
SCAN_INTERVAL = int(_CONF.get("scan_interval", 1440) or 0)
# A sweep of a few hundred addresses at the InternetDB pace takes several minutes; RQ's default is 300 seconds.
JOB_TIMEOUT = int(_CONF.get("job_timeout", 7200) or 7200)


class ShodanScanJob(JobRunner):
    class Meta:
        name = "Shodan exposure scan"

    @classmethod
    def enqueue(cls, *args, **kwargs):
        # Every path (Scan now, system schedule, reschedule) goes through here; RQ reads job_timeout.
        kwargs.setdefault("job_timeout", JOB_TIMEOUT)
        return super().enqueue(*args, **kwargs)

    def run(self, *args, **kwargs):
        self.job.data = run_scan(log=self.logger)


if SCAN_INTERVAL > 0:
    ShodanScanJob = system_job(interval=SCAN_INTERVAL)(ShodanScanJob)
