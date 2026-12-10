"""URL routing for NetBox Shodan plugin."""

from django.urls import path

from .views import ExposureView, ScanNowView

urlpatterns = [
    path("", ExposureView.as_view(), name="exposure"),
    path("scan/", ScanNowView.as_view(), name="scan"),
]
