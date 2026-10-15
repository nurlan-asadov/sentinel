"""Shared Dark Minimal tokens; no third-party assets or UI runtime dependencies."""
from __future__ import annotations
import os
from pathlib import Path
from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette

COLORS = {
    'background': '#0B0D10', 'sidebar': '#0E1116', 'surface': '#13171D',
    'raised': '#191E26', 'hover': '#202630', 'text': '#E8ECF2',
    'secondary': '#929BA9', 'muted': '#7D8796', 'border': '#252C36',
    'accent': '#75D6A2', 'Critical': '#E58A91', 'High': '#E8A083',
    'Medium': '#D5B574', 'Low': '#8AB4D9', 'Informational': '#929BA9',
}

STYLE = """
QWidget { background: #0B0D10; color: #E8ECF2; font-size: 13px; }
QMainWindow, QWidget#workspace { background: #0B0D10; }
QFrame#sidebar, QWidget#sidebar { background: #0E1116; border: 0; border-right: 1px solid #20252D; }
QFrame#topbar { background: #0E1116; border-bottom: 1px solid #20252D; }
QLabel { background: transparent; border: 0; }
QLabel#brand { font-size: 20px; font-weight: 600; letter-spacing: 1px; }
QLabel#brandCaption { font-size: 10px; color: #7D8796; letter-spacing: 1px; }
QLabel#navGroup { color: #7D8796; font-size: 10px; font-weight: 600; letter-spacing: 1.4px; padding-left: 12px; }
QPushButton#nav { border: 0; border-left: 2px solid transparent; border-radius: 5px; background: transparent; color: #929BA9; text-align: left; padding: 10px 12px; }
QPushButton#nav:hover { background: #191E26; color: #E8ECF2; }
QPushButton#nav:checked { background: #17251F; color: #98DDB8; border-left: 2px solid #75D6A2; }
QLabel#pageTitle { font-size: 21px; font-weight: 600; color: #E8ECF2; }
QLabel#pageDescription { color: #929BA9; font-size: 12px; }
QLabel#eyebrow { color: #7D8796; font-size: 10px; font-weight: 600; letter-spacing: 1.4px; }
QLabel#sectionTitle { font-size: 13px; font-weight: 600; }
QLabel#secondary { color: #929BA9; }
QLabel#muted { color: #7D8796; font-size: 11px; }
QLabel#mono { font-family: 'Consolas'; font-size: 12px; }
QLabel#healthy { color: #75D6A2; font-size: 11px; }
QFrame#card { background: #13171D; border: 1px solid #252C36; border-radius: 8px; }
QLabel#statValue { font-size: 24px; font-weight: 600; }
QLabel#statLabel { color: #929BA9; font-size: 11px; }
QLabel#statNote { color: #7D8796; font-size: 10px; }
QWidget#field { background: transparent; }
QWidget#tableEmpty { background: #13171D; }
QFrame#notice { background: #15251D; border: 1px solid #345440; border-radius: 6px; }
QFrame#notice[level='error'] { background: #2A1C1F; border-color: #72454B; }
QFrame#notice[level='info'] { background: #18212B; border-color: #35475B; }
QFrame#inspector { background: #13171D; border: 1px solid #252C36; border-radius: 8px; }
QPushButton, QToolButton { background: #191E26; color: #D6DCE5; border: 1px solid #303846; border-radius: 6px; padding: 7px 12px; min-height: 18px; }
QPushButton:hover, QToolButton:hover { background: #252C36; border-color: #465363; }
QPushButton:pressed { background: #303846; }
QPushButton[primary='true'] { background: #75D6A2; color: #0B1610; border-color: #75D6A2; font-weight: 600; }
QPushButton[primary='true']:hover { background: #8BE0B2; }
QPushButton[quiet='true'] { border-color: transparent; background: transparent; color: #929BA9; }
QPushButton:disabled { color: #59616F; background: #13171D; border-color: #20252D; }
QPushButton:focus, QToolButton:focus, QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QDateTimeEdit:focus, QTextEdit:focus, QTableView:focus { border: 1px solid #75D6A2; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateTimeEdit { background: #13171D; border: 1px solid #2C333E; border-radius: 5px; padding: 7px 9px; selection-background-color: #244334; placeholder-text-color: #7D8796; }
QLineEdit:disabled, QComboBox:disabled { color: #657080; }
QComboBox::drop-down { width: 20px; border: 0; }
QComboBox QAbstractItemView { background: #191E26; border: 1px solid #303846; selection-background-color: #244334; }
QCheckBox { background: transparent; spacing: 9px; }
QCheckBox::indicator { width: 15px; height: 15px; border: 1px solid #465363; border-radius: 3px; background: #101419; }
QCheckBox::indicator:checked { background: #75D6A2; border-color: #75D6A2; image: none; }
QCheckBox:focus { color: #98DDB8; }
QTableWidget, QTableView { background: #13171D; alternate-background-color: #151A21; border: 0; gridline-color: transparent; selection-background-color: #21332B; selection-color: #E8ECF2; outline: 0; }
QTableView::item { padding: 5px 9px; border-bottom: 1px solid #1D232C; }
QTableView::item:hover { background: #1D252D; }
QTableView::item:selected { background: #21332B; }
QHeaderView::section { background: #191E26; color: #929BA9; font-size: 10px; font-weight: 600; border: 0; border-bottom: 1px solid #2A323E; padding: 10px 9px; }
QHeaderView { background: #191E26; }
QTextEdit, QTextBrowser, QPlainTextEdit { background: #13171D; border: 1px solid #252C36; border-radius: 6px; padding: 10px; selection-background-color: #244334; }
QTextEdit#code, QPlainTextEdit#code { font-family: 'Consolas'; font-size: 12px; }
QTabWidget::pane { border: 0; background: transparent; }
QTabBar::tab { background: transparent; color: #929BA9; border: 0; border-bottom: 2px solid transparent; padding: 10px 12px; }
QTabBar::tab:selected { color: #E8ECF2; border-bottom: 2px solid #75D6A2; }
QTabBar::tab:hover { color: #D6DCE5; background: #191E26; }
QScrollArea { background: transparent; border: 0; }
QScrollBar:vertical { background: #0E1116; width: 9px; margin: 0; }
QScrollBar::handle:vertical { background: #35404E; min-height: 32px; border-radius: 4px; }
QScrollBar:horizontal { background: #0E1116; height: 9px; margin: 0; }
QScrollBar::handle:horizontal { background: #35404E; min-width: 32px; border-radius: 4px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QSplitter::handle { background: #0B0D10; width: 10px; height: 10px; }
QStatusBar { background: #0E1116; color: #929BA9; border-top: 1px solid #20252D; font-size: 11px; }
QStatusBar::item { border: 0; }
QToolTip { background: #202630; color: #E8ECF2; border: 1px solid #3A4656; padding: 7px; }
QMenu { background: #191E26; border: 1px solid #303846; padding: 5px; }
QMenu::item { padding: 7px 24px; }
QMenu::item:selected { background: #244334; }
QDialog { background: #13171D; }
"""


def configure_app(app):
    if app.property('sentinelThemeConfigured'):
        return
    app.setStyle('Fusion')
    palette=QPalette()
    for role,color in [(QPalette.Window,'#0B0D10'),(QPalette.WindowText,'#E8ECF2'),
        (QPalette.Base,'#13171D'),(QPalette.AlternateBase,'#151A21'),(QPalette.Text,'#E8ECF2'),
        (QPalette.Button,'#191E26'),(QPalette.ButtonText,'#E8ECF2'),(QPalette.Highlight,'#244334'),
        (QPalette.HighlightedText,'#E8ECF2'),(QPalette.PlaceholderText,'#7D8796')]:
        palette.setColor(role,QColor(color))
    app.setPalette(palette)
    if not QFontDatabase.families():
        directory = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'Fonts'
        for filename in ('SegUIVar.ttf', 'segoeui.ttf', 'segoeuib.ttf', 'consola.ttf'):
            path = directory / filename
            if path.exists():
                QFontDatabase.addApplicationFont(str(path))
    available=QFontDatabase.families()
    family=next((name for name in ('Segoe UI Variable Text','Segoe UI Variable','Segoe UI') if name in available),'Segoe UI')
    app.setFont(QFont(family, 10))
    app.setStyleSheet(STYLE)
    app.setProperty('sentinelThemeConfigured',True)
