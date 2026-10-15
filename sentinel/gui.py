from .ui_theme import STYLE, configure_app
from .ui_window import Window, Bridge
from .ui_components import EvidenceTable


def make_table(columns):
    """Compatibility entry point for the previous UI's table factory."""
    return EvidenceTable(columns)
