"""Navigation menu items for NetBox Shodan Plugin."""

from django.conf import settings
from netbox.plugins import PluginMenu, PluginMenuItem

_items = (
    PluginMenuItem(
        link="plugins:netbox_shodan:exposure",
        link_text="Internet Exposure",
        permissions=["ipam.view_ipaddress"],
    ),
)

_menu = PluginMenu(label="Shodan", groups=(("Exposure", _items),), icon_class="mdi mdi-earth")

# top_level_menu=False puts this plugin's items under the shared "Plugins" menu
if settings.PLUGINS_CONFIG.get("netbox_shodan", {}).get("top_level_menu", False):
    menu = _menu
else:
    menu_items = _items
