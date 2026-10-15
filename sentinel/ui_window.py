"""Dark Minimal application shell; the existing backend remains unchanged."""
from __future__ import annotations
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from PySide6.QtCore import QObject, Qt, Signal, QTimer, QDateTime, QEvent
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDateTimeEdit,
    QDoubleSpinBox, QFrame, QGridLayout, QHBoxLayout, QLineEdit, QMainWindow,
    QMenu, QScrollArea, QSpinBox, QSplitter, QStackedWidget,
    QSystemTrayIcon, QTabWidget, QTextEdit, QVBoxLayout, QWidget, QStyle)
from .config import Config
from .engine import Engine
from .storage import Store
from .ui_actions import ActionsMixin
from .ui_snapshot_actions import SnapshotActions
from .snapshots import (read_dns, connection_record, connection_cells, connection_matches,
    dns_associations, enrich_dns)
from .ui_components import (NAVIGATION, EvidencePanel, EvidenceTable, Sidebar,
    StatCard, TableSection, button, label, line_icon, pretty_time)


class Bridge(QObject):
    snapshot=Signal(dict)
    completed=Signal(object,object)


PAGES=[('Overview','Your network at a glance.'),
    ('Network connections','Current connections. Select a row for details.'),
    ('DNS activity','Recorded DNS queries from the existing Sysmon source.'),
    ('Security alerts','Items that meet the existing detection rules and need a closer look.'),
    ('Threat analysis','Understand a finding, its evidence, and the next steps.'),
    ('Reports','Export current snapshots or retained investigation evidence.'),
    ('Settings','Configure collection, retention, and optional external services.')]

TABLES={
    'overview':(['APPLICATION','REMOTE ENDPOINT','PROTOCOL','FIRST OBSERVED'],[210,230,90,230]),
    'connections':(['APPLICATION','PID','PROTOCOL','LOCAL ENDPOINT','REMOTE ENDPOINT','STATE','HOSTNAME','DETECTION'],[185,65,80,170,180,110,170,120]),
    'processes':(['PROCESS','PID','PARENT PID','SEVERITY','SCORE','SIGNATURE','PARENT','EXECUTABLE PATH'],[205,70,90,110,65,125,160,330]),
    'dns':(['TIME','APPLICATION / PID','DOMAIN','TYPE','RESPONSE','RESULT','INDICATOR'],[195,185,230,80,220,100,120]),
    'behavior':(['FINDING','SEVERITY','CONFIDENCE','AFFECTED PROCESS','WHY IT WAS FLAGGED'],[180,110,110,230,400]),
    'intel':(['SOURCE','IP ADDRESS','FRESHNESS','CHECKED AT','EXPIRES AT','EVIDENCE'],[130,175,100,205,205,300]),
    'alerts':(['SEVERITY','AFFECTED ITEM','REMOTE IP','REASON','LAST SEEN','STATUS'],[110,210,160,340,200,130]),
    'timeline':(['OBSERVED AT','EVENT TYPE','SOURCE','PROCESS IDENTITY','EVIDENCE'],[210,200,150,210,380]),
    'recent':(['SEVERITY','PROCESS','FINDING','LAST SEEN'],[110,190,230,180])}


def field(title,widget):
    container=QWidget();container.setObjectName('field');layout=QVBoxLayout(container);layout.setContentsMargins(0,0,0,0);layout.setSpacing(5)
    layout.addWidget(label(title,'sectionTitle'));layout.addWidget(widget);return container


class Window(SnapshotActions,ActionsMixin,QMainWindow):
    def __init__(self,config,directory,start_engine=True):
        super().__init__()
        self.config,self.directory=config,directory
        self.setWindowTitle('Sentinel � Endpoint Investigation');self.resize(1500,940);self.setMinimumSize(1000,680)
        self.db=Store(directory/'sentinel.db');self.bridge=Bridge()
        self.bridge.snapshot.connect(self.receive);self.bridge.completed.connect(self.job_done)
        self.pool=ThreadPoolExecutor(max_workers=2,thread_name_prefix='investigate')
        self.pending=0;self.closing=False;self.history_busy=False
        self.state={'processes':[],'connections':[],'gaps':[]};self.history={'alerts':[],'events':[],'reps':[],'alert_counts':{}}
        self.engine=Engine(config,directory,self.bridge.snapshot.emit)
        self.session_destinations=set();self.latest_new=0;self.last_snapshot=0;self.history_summary='Local history not yet loaded'
        self.tables={};self.pages={};self.action_buttons=[];self.result_record={};self.preview_data=None
        self.syncing_settings=False;self.form_dirty=False;self.collection_error=None
        self.dns_records=[];self.dns_correlation_records=[];self.dns_loaded_at=None;self.dns_max_event_id=0;self.dns_total=0;self.open_alert_count=0
        root=QWidget();root.setObjectName('workspace');self.setCentralWidget(root)
        shell=QHBoxLayout(root);shell.setContentsMargins(0,0,0,0);shell.setSpacing(0)
        self.nav=Sidebar();self.nav.currentRowChanged.connect(self.page_changed);shell.addWidget(self.nav)
        column=QWidget();body=QVBoxLayout(column);body.setContentsMargins(0,0,0,0);body.setSpacing(0);shell.addWidget(column,1)
        top=QFrame();top.setObjectName('topbar');top.setFixedHeight(48);bar=QHBoxLayout(top);bar.setContentsMargins(24,0,24,0)
        bar.addWidget(label('Local network monitoring','sectionTitle'));bar.addStretch()
        self.live_status=label('Waiting for telemetry','secondary');bar.addWidget(self.live_status);bar.addSpacing(14)
        refresh=button('Refresh',self.refresh_active,quiet=True);refresh.setIcon(line_icon('refresh'));bar.addWidget(refresh);body.addWidget(top)
        self.notification=QFrame();self.notification.setObjectName('notice');self.notification.hide()
        n=QHBoxLayout(self.notification);n.setContentsMargins(14,8,10,8);self.notification_text=label('','secondary',True)
        n.addWidget(self.notification_text,1);n.addWidget(button('Dismiss',self.notification.hide,quiet=True))
        notify_area=QVBoxLayout();notify_area.setContentsMargins(24,8,24,0);notify_area.addWidget(self.notification);body.addLayout(notify_area)
        self.notice_timer=QTimer(self);self.notice_timer.setSingleShot(True);self.notice_timer.timeout.connect(self.notification.hide)
        self.splitter=QSplitter(Qt.Horizontal);self.splitter.setChildrenCollapsible(False);self.splitter.setHandleWidth(12)
        content=QWidget();self.content=content;cl=QVBoxLayout(content);cl.setContentsMargins(24,18,24,18);cl.setSpacing(16)
        header=QHBoxLayout();head=QVBoxLayout();head.setSpacing(5)
        self.eyebrow=label('MONITOR / OVERVIEW','eyebrow');self.page_title=label('Overview','pageTitle');self.page_description=label('','pageDescription',True)
        self.eyebrow.hide()
        for w in (self.eyebrow,self.page_title,self.page_description):head.addWidget(w)
        header.addLayout(head,1);cl.addLayout(header)
        self.stack=QStackedWidget();cl.addWidget(self.stack,1);self.splitter.addWidget(content)
        self.inspector=EvidencePanel();self.inspector.hide();self.splitter.addWidget(self.inspector);self.splitter.setStretchFactor(0,1)
        self.inspector.closeRequested.connect(self.inspector.hide);self.inspector.inspectRequested.connect(self.inspect_context)
        self.inspector.visibilityChanged.connect(lambda visible:self.content.setVisible(not visible or self.width()>=1360))
        self.inspector.processRequested.connect(lambda:self.related('processes'));self.inspector.networkRequested.connect(lambda:self.related('connections'));body.addWidget(self.splitter,1)
        self.inspector.analysisRequested.connect(self.investigate_context)
        self.inspector.ipRequested.connect(lambda:self.lookup_ip(self.result_record.get('remote_ip','')))
        self.exit_requested=False;self.tray_available=QSystemTrayIcon.isSystemTrayAvailable()
        self.notification_last_sent=0.0;self.notification_last_rank=0;self.last_notification_id=None
        self.build_overview()
        for key in ('connections','dns','alerts'):self.build_table_page(key)
        self.build_analysis()
        self.build_reports();self.build_settings()
        self.statusBar().setSizeGripEnabled(False);self.task_status=label('0 background tasks','muted');self.statusBar().addPermanentWidget(self.task_status)
        self.statusBar().showMessage('Local-first � Polling is best effort � No automatic external lookups')
        self.nav.setCurrentRow(0)
        self.history_timer=QTimer(self);self.history_timer.timeout.connect(self.refresh_history);self.history_timer.start(7000)
        self.freshness_timer=QTimer(self);self.freshness_timer.timeout.connect(self.update_freshness);self.freshness_timer.start(1000)
        self.setup_tray()
        for title,shortcut,callback in [('Find records',QKeySequence.Find,self.focus_search),('Refresh current view',QKeySequence.Refresh,self.refresh_active),('Close investigation panel',QKeySequence(Qt.Key_Escape),self.inspector.hide)]:
            action=QAction(title,self);action.setShortcut(shortcut);action.triggered.connect(callback);self.addAction(action)
        if start_engine:self.engine.start()
        QTimer.singleShot(0,self.refresh_history)

    def setup_tray(self):
        self.tray_icon=QSystemTrayIcon(self)
        self.tray_icon.setIcon(QApplication.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon))
        self.tray_icon.setToolTip('Sentinel - waiting for telemetry')
        menu=QMenu(self)
        open_action=menu.addAction('Open Sentinel');open_action.triggered.connect(self.restore_from_tray)
        self.tray_status_action=menu.addAction('Monitoring Status: Starting');self.tray_status_action.setEnabled(False)
        self.tray_alert_menu=menu.addMenu('Recent Security Alerts')
        self.tray_alert_signature=None
        self.refresh_tray_alert_menu()
        menu.addAction('Refresh now',self.refresh_active)
        self.tray_pause_action=menu.addAction('Pause Monitoring',lambda checked=False:self.set_monitoring_paused(True))
        self.tray_resume_action=menu.addAction('Resume Monitoring',lambda checked=False:self.set_monitoring_paused(False))
        self.tray_resume_action.setEnabled(False)
        menu.addAction('Notification Settings',self.open_notification_settings)
        menu.addSeparator()
        exit_action=menu.addAction('Exit Sentinel');exit_action.triggered.connect(self.exit_application)
        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(lambda reason:self.restore_from_tray()
            if reason in (QSystemTrayIcon.ActivationReason.Trigger,QSystemTrayIcon.ActivationReason.DoubleClick) else None)
        self.tray_icon.messageClicked.connect(self.open_latest_notification)
        if self.tray_available:self.tray_icon.show()
        else:self.tray_icon.hide()

    def restore_from_tray(self):
        self.showNormal();self.raise_();self.activateWindow()

    def exit_application(self):
        self.exit_requested=True
        self.close()

    def refresh_tray_alert_menu(self):
        if not hasattr(self,'tray_alert_menu'):return
        alerts=[a for a in self.history.get('alerts',[]) if a.get('status')=='open'][:5]
        signature=tuple(a.get('id') for a in alerts)
        if signature==self.tray_alert_signature:return
        self.tray_alert_signature=signature;self.tray_alert_menu.clear()
        if not alerts:
            empty=self.tray_alert_menu.addAction('No open security alerts');empty.setEnabled(False)
            return
        for alert in alerts:
            payload=alert.get('payload') or {};process=payload.get('process') or {}
            indicators=payload.get('indicators') or [];reason=indicators[0].get('code','Finding') if indicators else 'Finding'
            title=f"{alert.get('level','Alert')} � {process.get('name','Unknown process')} � {reason}"
            self.tray_alert_menu.addAction(title,lambda checked=False,uid=alert['id']:self.open_alert_from_tray(uid))

    def open_alert_from_tray(self,alert_id):
        self.navigate('alerts')
        table=self.tables['alerts'];table.search.clear();self.severity.setCurrentIndex(0);self.alert_status.setCurrentIndex(0)
        def select_alert():
            for i in range(table.rowCount()):
                row=table.item(i,0).data(Qt.UserRole)
                if row.get('id')==alert_id:
                    table.selectRow(i);self.record_selected('alerts',row);return
            row=next((a for a in self.history.get('alerts',[]) if a.get('id')==alert_id),None)
            if row:self.record_selected('alerts',row)
            else:self.refresh_history()
        QTimer.singleShot(0,select_alert)

    def open_latest_notification(self):
        if self.last_notification_id:self.open_alert_from_tray(self.last_notification_id)

    def open_notification_settings(self):
        self.navigate('settings');self.settings_tabs.setCurrentIndex(0)
        control=self.setting_controls.get('native_notifications')
        if control:control.setFocus()

    def set_monitoring_paused(self,paused):
        self.engine.set_paused(paused)
        self.tray_pause_action.setEnabled(not paused);self.tray_resume_action.setEnabled(paused)
        if paused:
            self.stats[3].update_value('Paused','Collection paused by user')
            self.live_status.setText('Monitoring paused');self.nav.health_label.setText('Monitoring paused')
            self.health.setText('Monitoring paused by user. Existing collected evidence remains available.')
        else:
            self.stats[3].update_value('Resuming','Waiting for the next collector snapshot')
            self.live_status.setText('Monitoring resuming');self.nav.health_label.setText('Monitoring resuming')
            self.health.setText('Monitoring resumed. Waiting for a fresh snapshot.')
        if self.tray_available:self.tray_icon.setToolTip('Sentinel - monitoring '+('paused' if paused else 'resuming'))
        self.tray_status_action.setText('Monitoring Status: '+('Paused' if paused else 'Resuming'))
        self.notice('Monitoring paused by user.' if paused else 'Monitoring resumed.','info')

    def changeEvent(self,event):
        super().changeEvent(event)
        if (event.type()==QEvent.Type.WindowStateChange and self.isMinimized()
                and self.config.minimize_to_tray and self.tray_available and not self.closing):
            self.hide()

    def table(self,key):
        columns,widths=TABLES[key];table=EvidenceTable(columns,widths)
        table.recordSelected.connect(lambda row,k=key:self.record_selected(k,row));table.copied.connect(self.notice)
        table.selectionStateChanged.connect(lambda enabled,k=key:self.selection_state(k,enabled))
        self.tables[key]=table;return table

    def build_overview(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,0,0);layout.setSpacing(12)
        self.stats=[];cards=QGridLayout();cards.setSpacing(12)
        for i,(title,note) in enumerate([('CONNECTIONS','Remote endpoints in the latest snapshot'),('RECENT DNS QUERIES','Last 15 minutes � observed only'),('ALERTS TO REVIEW','Open alerts from existing detection rules'),('MONITORING','Waiting for the first snapshot')]):
            card=StatCard(title,note);self.stats.append(card);cards.addWidget(card,0,i)
        layout.addLayout(cards)
        row=QHBoxLayout();self.health=label('Waiting for monitoring data.','secondary',True);row.addWidget(self.health,1);row.addWidget(button('Monitoring details',self.show_collection_limits,quiet=True));layout.addLayout(row)
        self.metrics=label('','muted',True);self.metrics.hide()
        self.table('recent').set_empty('No alerts to review','Only findings that meet detection criteria appear here.')
        self.table('overview').set_empty('No recent network activity','Current remote endpoints appear when the collector observes them.')
        self.overview_sections={}
        for title,key,target in [('Recent alerts','recent','alerts'),('Recent network activity','overview','connections')]:
            table=self.tables[key];table.setMinimumHeight(65)
            section=TableSection(title,table);section.header_layout.addWidget(button('View all',lambda checked=False,k=target:self.navigate(k),quiet=True))
            self.overview_sections[key]=section;section.setFixedHeight(150);layout.addWidget(section)
        layout.addStretch();self.pages['overview']=page
        scroll=QScrollArea();scroll.setWidgetResizable(True);scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff);scroll.setWidget(page);self.stack.addWidget(scroll)


    def selection_action(self,layout,text,key,callback):
        w=button(text,callback);w.setEnabled(False);layout.addWidget(w);self.action_buttons.append((key,w));return w

    def build_analysis(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,0,0)
        self.analysis_tabs=QTabWidget();layout.addWidget(self.analysis_tabs)
        for title,key in [('Findings','behavior'),('Processes','processes'),('Reputation','intel')]:
            self.analysis_tabs.addTab(self.build_table_page(key,embedded=True),title)
        self.analysis_tabs.currentChanged.connect(lambda:self.inspector.hide())
        self.pages['analysis']=page;self.stack.addWidget(page)

    def navigate(self,key):
        target={'processes':'behavior','intel':'behavior','timeline':'reports'}.get(key,key)
        index=next(i for i,item in enumerate(NAVIGATION) if item[2]==target)
        self.inspector.hide();self.nav.setCurrentRow(index)
        if key in ('behavior','processes','intel'):self.analysis_tabs.setCurrentIndex(('behavior','processes','intel').index(key))
        if key=='timeline':self.report_tabs.setCurrentIndex(2)

    def render_connections(self):
        association=dns_associations(self.dns_correlation_records);rows=[];activity=[]
        for c in self.state.get('connections',[]):
            p=c['process'];risk=self.risk_by_process.get(f"{p.get('pid')}:{p.get('started')}",{})
            record=connection_record(c,risk,association);row={**c,'_risk':risk,'_connection_record':record}
            rows.append((connection_cells(record),row))
            if c.get('remote_ip'):activity.append(row)
        self.fill(self.tables['connections'],rows)
        activity.sort(key=lambda r:r.get('first_observed',r.get('time',0)),reverse=True)
        self.fill(self.tables['overview'],[([r['process']['name'],r['_connection_record']['remote_ip']+':'+str(r['_connection_record']['remote_port']),r['protocol'],self.stamp(r.get('first_observed',r['time']))],r) for r in activity[:3]])
        self.compact_overview('overview')
        self.connections_stamp.setText(f"Collected {self.stamp(self.state['time'])} � {len(rows):,} sockets � Current snapshot, not full history")

    def open_threat_analysis(self):
        row=self.selected(self.tables['alerts'])
        if not row:return
        row=dict(row);row.pop('_triage',None)
        self.navigate('behavior');self.record_selected('behavior',row)

    def compact_overview(self,key):
        table=self.tables[key];count=table.rowCount()
        section=self.overview_sections[key]
        body=70 if not count else count*table.verticalHeader().defaultSectionSize()
        height=section.header_layout.sizeHint().height()+table.horizontalHeader().sizeHint().height()+body+table.horizontalScrollBar().sizeHint().height()+6
        section.setFixedHeight(height)

    def investigate_context(self):
        row=dict(self.result_record);row.pop('_triage',None)
        self.navigate('behavior');self.record_selected('behavior',row)

    def build_table_page(self,key,embedded=False):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,10 if embedded else 0,0,0);layout.setSpacing(10)
        table=self.table(key);search=QHBoxLayout();search.setSpacing(8);search.addWidget(table.search,1)
        def combo(items,name):
            w=QComboBox();w.addItems(items);w.setAccessibleName(name);search.addWidget(w);return w
        if key=='connections':
            table.search.setPlaceholderText('Search application, IP address, or hostname')
            self.protocol=combo(['All protocols','TCP','UDP'],'Protocol filter')
            self.connection_status=combo(['All statuses','ESTABLISHED','LISTEN','SYN_SENT','SYN_RECV','TIME_WAIT','CLOSE_WAIT','FIN_WAIT1','FIN_WAIT2','CLOSING','LAST_ACK','CLOSED','NONE','Unavailable'],'Connection state filter')
            self.connection_scope=combo(['All sockets','Remote endpoints','Listeners','With risk indicators'],'Connection scope')
            for w in (self.protocol,self.connection_status,self.connection_scope):w.currentTextChanged.connect(table.apply_filter)
            table.predicate=self.connection_matches
        elif key=='dns':
            table.search.setPlaceholderText('Search domains')
            self.dns_period=QComboBox();self.dns_period.setAccessibleName('DNS time range')
            for title,seconds in [('Last 15 minutes',900),('Last hour',3600),('Last 24 hours',86400),('All retained',None)]:self.dns_period.addItem(title,seconds)
            self.dns_period.setCurrentIndex(2);search.addWidget(self.dns_period)
            self.dns_period.currentIndexChanged.connect(self.refresh_history)
            table.predicate=lambda row:table.search.text().casefold().strip() in row.get('_dns_record',{}).get('domain','').casefold()
        elif key in ('processes','behavior'):
            table.severity=combo(['All severities','Critical','High','Medium','Low','Informational'],'Severity filter');table.severity.currentTextChanged.connect(table.apply_filter)
            table.predicate=lambda row,t=table:t.severity.currentText()=='All severities' or row.get('level')==t.severity.currentText()
        elif key=='alerts':
            self.severity=combo(['All','Critical','High','Medium','Low','Informational'],'Alert severity');self.alert_status=combo(['All statuses','open','acknowledged','false_positive'],'Alert status')
            self.severity.currentTextChanged.connect(table.apply_filter);self.alert_status.currentTextChanged.connect(table.apply_filter)
            table.predicate=lambda row:(self.severity.currentText()=='All' or row.get('level')==self.severity.currentText()) and (self.alert_status.currentText()=='All statuses' or row.get('status')==self.alert_status.currentText())
        elif key=='timeline':
            self.event_type=combo(['All event types'],'Event type filter');self.event_type.currentTextChanged.connect(table.apply_filter);table.predicate=lambda row:self.event_type.currentText()=='All event types' or row.get('kind')==self.event_type.currentText()
        elif key=='intel':
            self.intel_freshness=combo(['All cache states','Fresh','Expired'],'Cache freshness');self.intel_freshness.currentTextChanged.connect(table.apply_filter);table.predicate=lambda row:self.intel_freshness.currentText()=='All cache states' or ('Fresh' if row.get('expires',0)>time.time() else 'Expired')==self.intel_freshness.currentText()
        layout.addLayout(search)
        actions=QHBoxLayout();actions.setSpacing(7)
        if key in ('connections','dns'):
            actions.addWidget(button('Refresh',self.refresh_connections if key=='connections' else self.refresh_history,quiet=True))
            scope=QComboBox();scope.setAccessibleName('Export scope')
            scope.addItems(['All collected connections','Filtered results only'] if key=='connections' else ['All DNS in chosen time range','Filtered domains only'])
            if key=='connections':self.connection_export_scope=scope
            else:self.dns_export_scope=scope
            actions.addWidget(scope)
            export_button=button('Export All' if key=='connections' else 'Export DNS',lambda checked=False,k=key:self.export_connections() if k=='connections' else self.export_dns(),primary=True)
            if key=='connections':self.export_all_button=export_button
            else:self.export_dns_button=export_button
            actions.addWidget(export_button);actions.addStretch()
            self.selection_action(actions,'Details',key,lambda checked=False,t=table,k=key:self.record_selected(k,self.selected(t)))
            self.selection_action(actions,'Copy',key,lambda checked=False,t=table:self.copy_record(t))
        elif key=='alerts':
            self.selection_action(actions,'Investigate',key,self.open_threat_analysis)
            self.selection_action(actions,'Mark reviewed',key,lambda:self.status_selected('acknowledged'))
            self.selection_action(actions,'Details',key,lambda:self.record_selected('alerts',self.selected(table)))
            from PySide6.QtWidgets import QMenu
            more=self.selection_action(actions,'More',key,lambda:None);menu=QMenu(more)
            menu.addAction('Mark false positive',lambda:self.status_selected('false_positive'));menu.addAction('Suppress process for 24 hours',self.suppress_selected);menu.addAction('Copy alert',lambda:self.copy_record(table));more.setMenu(menu);actions.addStretch()
        else:
            if key in ('processes','behavior'):self.selection_action(actions,'Inspect file',key,lambda checked=False,t=table:self.inspect_selected(t))
            self.selection_action(actions,'Copy record',key,lambda checked=False,t=table:self.copy_record(t))
            self.selection_action(actions,'View evidence',key,lambda checked=False,t=table,k=key:self.record_selected(k,self.selected(t)))
            if key=='processes':
                self.selection_action(actions,'Open folder',key,lambda:self.open_folder(self.tables['processes']));self.selection_action(actions,'Defender scan.',key,self.scan_selected)
            actions.addStretch()
        layout.addLayout(actions)
        if key=='connections':
            self.connections_stamp=label('Waiting for the first connection snapshot.','muted',True);layout.addWidget(self.connections_stamp)
            self.snapshot_status=label('Export All includes every collected socket, regardless of search, unless you explicitly choose filtered results.','muted',True);layout.addWidget(self.snapshot_status)
        elif key=='dns':
            self.dns_stamp=label('Reading recorded DNS observations.','muted',True);layout.addWidget(self.dns_stamp)
            self.dns_export_status=label('CSV / JSON export includes all retained DNS observations in the chosen time range.','muted',True);layout.addWidget(self.dns_export_status)
        if key=='intel':
            card=QFrame();card.setObjectName('card');r=QHBoxLayout(card);r.setContentsMargins(14,12,14,12)
            self.ip_input=QLineEdit();self.ip_input.setPlaceholderText('IP address for a deliberate reputation lookup');self.ip_input.setAccessibleName('IP address for manual lookup');r.addWidget(self.ip_input,1)
            r.addWidget(button('Check IP.',lambda:self.lookup_ip(self.ip_input.text().strip()),primary=True));layout.addWidget(card);self.ip_input.returnPressed.connect(lambda:self.lookup_ip(self.ip_input.text().strip()))
        title={'connections':'Current connections','processes':'Process identities','dns':'Recorded DNS queries','behavior':'Behavioral findings','intel':'Cached reputation results','alerts':'Security alerts','timeline':'Retained local events'}[key]
        layout.addWidget(TableSection(title,table),1)
        note={'connections':'Snapshot only. Polling may miss brief connections. Hostnames are observed DNS associations, not verified server identity.',
            'processes':'Newly observed executable files are hashed and signature-checked in a bounded background queue (up to 256 MiB each). Larger files and denied or changed files show unavailable metadata. Inspect file can retry manually.',
            'dns':'Visibility: existing Sysmon Event 22 only. Encrypted or application-specific DNS can be missing. Query type and process identity may be unavailable.',
            'behavior':'Findings are suspicious or inconclusive indicators; severity and confidence are separate. Select a finding for reasons, evidence, and next steps.',
            'intel':'Lookups remain manual. A clean, missing or expired result does not establish safety.',
            'alerts':'Only existing detection criteria create these alerts. Suspicious does not mean confirmed malware.',
            'timeline':'Latest 2,000 retained events shown. Full investigation reports cover the retained data in your chosen time range.'}[key]
        layout.addWidget(label(note,'muted',True))
        if key=='dns':table.set_empty('No DNS observations in this range','Requires an existing readable Sysmon source. An empty view does not mean there were no DNS queries.')
        elif key=='intel':table.set_empty('No cached reputation results','Local indicator lists work without API keys. External lookups are optional.')
        elif key in ('behavior','alerts'):table.set_empty('No findings in this view','Only records produced by the existing detection engine appear here.')
        self.pages[key]=page
        if not embedded:self.stack.addWidget(page)
        return page


    def build_reports(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,0,0);self.report_tabs=QTabWidget();layout.addWidget(self.report_tabs)
        local=QWidget();ll=QVBoxLayout(local);ll.setContentsMargins(0,15,0,0);ll.setSpacing(14)
        card=QFrame();card.setObjectName('card');form=QVBoxLayout(card);form.setContentsMargins(20,18,20,18);form.setSpacing(16)
        form.addWidget(label('Export investigation','sectionTitle'));form.addWidget(label('Reports include paths, endpoints, timestamps, reputation sources, and technical evidence. Choose a local destination.','secondary',True))
        row=QHBoxLayout();row.setSpacing(14);self.range_start=QDateTimeEdit();self.range_end=QDateTimeEdit()
        self.range_start.setDateTime(QDateTime.currentDateTime().addDays(-14));self.range_end.setDateTime(QDateTime.currentDateTime().addDays(1))
        for w in (self.range_start,self.range_end):w.setCalendarPopup(True);w.setDisplayFormat('yyyy-MM-dd HH:mm:ss');w.setMinimumWidth(0)
        row.addWidget(field('From � local time',self.range_start),1);row.addWidget(field('To � local time',self.range_end),1)
        self.export_format=QComboBox();self.export_format.addItems(['JSON','CSV','HTML','Markdown']);row.addWidget(field('File format',self.export_format),1);form.addLayout(row)
        self.only_selected=QCheckBox('Only selected alerts and related process events');form.addWidget(self.only_selected)
        quick=QHBoxLayout();quick.addWidget(button('Export current connections',lambda:self.export_connections(force_all=True)));quick.addWidget(button('Export DNS in report time range',lambda:self.export_dns(force_all=True,report_range=True)));quick.addStretch();form.addLayout(quick)
        form.addWidget(label('All formats retain evidence details and collection limits. Selected scope also includes in-range reputation and audit context.','muted',True))
        row=QHBoxLayout();row.addWidget(button('Export investigation.',self.export_report,primary=True));row.addWidget(button('Select security events',lambda:self.navigate('alerts'),quiet=True));row.addStretch();form.addLayout(row)
        self.export_status=label('No export requested this session.','secondary',True);form.addWidget(self.export_status);ll.addWidget(card)
        card=QFrame();card.setObjectName('card');cl=QVBoxLayout(card);cl.setContentsMargins(20,16,20,16);cl.setSpacing(10)
        cl.addWidget(label('Investigation utilities','sectionTitle'));cl.addWidget(label('Review original Windows logs. Containment remains a reviewed manual procedure in docs/FIREWALL.md; Sentinel does not change firewall rules.','secondary',True))
        row=QHBoxLayout();row.addWidget(button('Open Windows security logs',self.open_logs));row.addStretch();cl.addLayout(row);ll.addWidget(card);ll.addStretch();self.report_tabs.addTab(local,'Local export')
        ai=QWidget();al=QVBoxLayout(ai);al.setContentsMargins(0,15,0,0);al.setSpacing(12)
        al.addWidget(label('AI assistance � optional','sectionTitle'));al.addWidget(label('Disabled by default. Preview sends nothing. Only scores, severity, fixed indicator codes and generic limits enter the redacted data payload. Sending requires explicit confirmation.','secondary',True))
        row=QHBoxLayout();row.addWidget(button('Generate redacted preview',self.preview_ai));self.ai_send=button('Send preview.',self.send_ai);self.ai_send.setEnabled(False);row.addWidget(self.ai_send);row.addStretch();al.addLayout(row)
        self.ai_preview=QTextEdit();self.ai_preview.setObjectName('code');self.ai_preview.setReadOnly(True);self.ai_preview.setPlaceholderText('Generate a preview to review the exact redacted data payload.');al.addWidget(self.ai_preview,1)
        al.addWidget(label('AI enabled in running configuration.' if self.config.ai_enabled else 'AI is disabled. Configure a provider in Settings and restart to enable it.','muted',True));self.report_tabs.addTab(ai,'Controlled AI sharing')
        self.report_tabs.addTab(self.build_table_page('timeline',embedded=True),'Event history')
        self.pages['reports']=page;self.stack.addWidget(page)

    def settings_card(self,title,description):
        card=QFrame();card.setObjectName('card');lay=QVBoxLayout(card);lay.setContentsMargins(18,16,18,16);lay.setSpacing(12)
        lay.addWidget(label(title,'sectionTitle'));lay.addWidget(label(description,'secondary',True));grid=QGridLayout();grid.setHorizontalSpacing(20);grid.setVerticalSpacing(14);lay.addLayout(grid);return card,grid

    def build_settings(self):
        page=QWidget();outer=QVBoxLayout(page);outer.setContentsMargins(0,0,0,0);outer.setSpacing(12)
        row=QHBoxLayout();self.settings_status=label('Settings apply after restart. Current monitoring continues.','secondary',True);row.addWidget(self.settings_status,1);row.addWidget(button('Save settings',self.save_settings,primary=True));outer.addLayout(row)
        self.settings_tabs=QTabWidget();outer.addWidget(self.settings_tabs,1);self.setting_controls={};containers={}
        for title,key in [('Monitoring','collection'),('Privacy and providers','privacy')]:
            scroll=QScrollArea();scroll.setWidgetResizable(True);scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            content=QWidget();lay=QVBoxLayout(content);lay.setContentsMargins(0,14,10,12);lay.setSpacing(14);scroll.setWidget(content);self.settings_tabs.addTab(scroll,title);containers[key]=lay
        card,grid=self.settings_card('Collection','Polling is best effort. Sysmon reads an existing local source; Sentinel does not install it. Only a matching Sysmon Event 3 can resolve direction for a current socket.')
        entries=[('poll_seconds','Polling interval � seconds',1,300),('window_seconds','Behavior window � seconds',60,86400),('min_beacon_observations','Minimum cadence observations',4,1000),('min_interval_seconds','Minimum interval � seconds',1,3600),('fanout_threshold','Destination fanout threshold',5,10000)]
        for i,(key,title,low,high) in enumerate(entries):
            w=QSpinBox();w.setRange(low,high);w.setValue(getattr(self.config,key));w.setAccessibleName(title);self.setting_controls[key]=w;w.valueChanged.connect(self.settings_changed);grid.addWidget(field(title,w),i//2,i%2)
        w=QDoubleSpinBox();w.setRange(.01,1);w.setSingleStep(.01);w.setDecimals(2);w.setValue(self.config.max_interval_cv);self.setting_controls['max_interval_cv']=w;w.valueChanged.connect(self.settings_changed);grid.addWidget(field('Maximum interval CV',w),2,1)
        w=QCheckBox('Read existing Sysmon events 1, 3, and 22');w.setChecked(self.config.sysmon_enabled);self.setting_controls['sysmon_enabled']=w;w.toggled.connect(self.settings_changed);grid.addWidget(w,3,0,1,2);containers['collection'].addWidget(card)
        card,grid=self.settings_card('Local retention','Pruning bounds table age and row count. SQLite can retain its allocated high-water file size.')
        for i,(key,title,low,high) in enumerate([('retention_days','Retain history � days',1,365),('max_rows','Maximum rows per table',1000,1000000)]):
            w=QSpinBox();w.setRange(low,high);w.setValue(getattr(self.config,key));self.setting_controls[key]=w;w.valueChanged.connect(self.settings_changed);grid.addWidget(field(title,w),0,i)
        containers['collection'].addWidget(card);containers['collection'].addWidget(label('No resource usage, packet capture, direct ETW/WFP reader or Windows Security audit setup is implemented. Protected processes and Event Log access can require extra privileges. Process command lines and service associations are not collected.','muted',True))
        card,grid=self.settings_card('Desktop behavior','Tray controls affect the application window only. Monitoring continues while Sentinel is minimized or hidden to the tray.')
        for i,(key,title) in enumerate([('minimize_to_tray','Hide in tray when minimized'),('close_to_tray','Keep running when window is closed'),('native_notifications','Show high and critical alert notifications')]):
            w=QCheckBox(title);w.setChecked(getattr(self.config,key));self.setting_controls[key]=w;w.toggled.connect(self.settings_changed)
            if key!='native_notifications' and not self.tray_available:w.setEnabled(False);w.setToolTip('Windows notification area is unavailable in this session.')
            grid.addWidget(w,i,0,1,2)
        containers['collection'].addWidget(card);containers['collection'].addStretch()
        card,grid=self.settings_card('External reputation','Manual lookups send one selected public IP, API key and normal request metadata. No file uploads.')
        for i,(key,title) in enumerate([('external_enabled','Allow external reputation lookups'),('vt_enabled','VirusTotal IP reports'),('abuse_enabled','AbuseIPDB � 30-day report window')]):
            w=QCheckBox(title);w.setChecked(getattr(self.config,key));self.setting_controls[key]=w;w.toggled.connect(self.settings_changed);grid.addWidget(w,i,0,1,2)
        containers['privacy'].addWidget(card)
        card,grid=self.settings_card('Optional AI provider','Only a redacted report preview is sent after confirmation. No automatic history or file uploads.')
        w=QCheckBox('Enable controlled AI sharing');w.setChecked(self.config.ai_enabled);self.setting_controls['ai_enabled']=w;w.toggled.connect(self.settings_changed);grid.addWidget(w,0,0,1,2)
        for i,(key,title,placeholder) in enumerate([('ai_endpoint','Complete HTTPS request endpoint','https://provider.example/v1/chat/completions'),('ai_model','Model identifier','Provider model name')]):
            w=QLineEdit(getattr(self.config,key));w.setPlaceholderText(placeholder);w.setAccessibleName(title);self.setting_controls[key]=w;w.textChanged.connect(self.settings_changed);grid.addWidget(field(title,w),i+1,0,1,2)
        containers['privacy'].addWidget(card)
        card,grid=self.settings_card('Provider credentials','Keys use Windows Credential Manager. They are never written to config, reports or local history.')
        self.key_provider=QComboBox();self.key_provider.addItems(['virustotal','abuseipdb','ai']);self.key_provider.setAccessibleName('Credential provider')
        self.key_value=QLineEdit();self.key_value.setEchoMode(QLineEdit.Password);self.key_value.setPlaceholderText('Enter a key; empty deletes the saved key');self.key_value.setAccessibleName('API key')
        grid.addWidget(field('Provider',self.key_provider),0,0);grid.addWidget(field('Secret value',self.key_value),0,1);grid.addWidget(button('Save credential',self.save_key),1,0);containers['privacy'].addWidget(card)
        containers['privacy'].addWidget(label('Local IP/CIDR lists remain in allowlist.txt and blocklist.txt in the data directory. Automatic URLhaus/Spamhaus feed downloads are not implemented. See README for details.','muted',True));containers['privacy'].addStretch()
        advanced=QWidget();al=QVBoxLayout(advanced);al.setContentsMargins(0,14,0,0);al.addWidget(label('Advanced JSON uses the existing schema. Saving still validates every field.','secondary',True))
        self.config_text=QTextEdit();self.config_text.setObjectName('code');self.config_text.setPlainText(json.dumps(asdict(self.config),indent=2));self.config_text.textChanged.connect(self.settings_changed);al.addWidget(self.config_text,1);self.settings_tabs.addTab(advanced,'Advanced JSON')
        self.previous_settings_tab=0;self.settings_tabs.currentChanged.connect(self.settings_tab_changed);self.pages['settings']=page;self.stack.addWidget(page)

    def page_changed(self,index):
        if not 0<=index<len(PAGES):return
        self.stack.setCurrentIndex(index);self.page_title.setText(PAGES[index][0]);self.page_description.setText(PAGES[index][1]);self.inspector.hide()
        if index in (2,3,4,5):self.refresh_history()


    def selected(self,table):return table.current_record()

    def selection_state(self,key,enabled):
        row=self.selected(self.tables[key]) if key in self.tables else {}
        process=self.process_from(row)
        for k,w in self.action_buttons:
            if k!=key:continue
            usable=enabled
            if w.text() in ('Inspect file','Open folder','Defender scan.'):usable=enabled and bool(process.get('path'))
            if w.text()=='IP reputation.':usable=enabled and bool(row.get('remote_ip'))
            w.setEnabled(usable)

    def fill(self,table,rows):
        table.set_rows(rows);key=next((k for k,t in self.tables.items() if t is table),None)
        self.selection_state(key,bool(table.current_record()) and not table.isRowHidden(table.currentRow()))

    def filter_table(self,table,text):table.search.setText(text);table.apply_filter()

    def connection_matches(self,row):
        record=row.get('_connection_record')
        if record is None:record=connection_record(row,row.get('_risk'))
        return connection_matches(record,self.connection_filters())


    def record_selected(self,key,row):
        if not row:return
        self.result_record=row;self.inspector.set_record(row);self.inspector.show();self.adapt_inspector()
        self.selection_state(key,True)

    def adapt_inspector(self):
        vertical=self.width()<1360;self.splitter.setOrientation(Qt.Vertical if vertical else Qt.Horizontal)
        self.content.setVisible(not self.inspector.isVisible() or not vertical)
        self.inspector.close_button.setText('Back to list' if vertical else 'Close')
        if self.inspector.isVisible():self.splitter.setSizes([0,self.height()] if vertical else [max(600,self.width()-640),350])

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,'inspector'):self.adapt_inspector()

    def inspect_context(self):
        class Selection:
            def __init__(self,row):self.row=row
            def current_record(self):return self.row
        if not self.process_from(self.result_record).get('path'):self.notice('Executable path unavailable for this record.','info');return
        self.inspect_selected(Selection(self.result_record))

    def related(self,key):
        p=self.process_from(self.result_record)
        if not p:self.notice('This record has no attributed process.','info');return
        self.navigate(key);table=self.tables[key];table.search.clear()
        if key=='connections':self.protocol.setCurrentIndex(0);self.connection_status.setCurrentIndex(0);self.connection_scope.setCurrentIndex(0)
        else:table.severity.setCurrentIndex(0)
        for i in range(table.rowCount()):
            row=table.item(i,0).data(Qt.UserRole);proc=self.process_from(row)
            if (proc.get('pid'),proc.get('started'))==(p.get('pid'),p.get('started')):
                table.selectRow(i);table.scrollToItem(table.item(i,0));self.record_selected(key,row);return
        self.notice('No current '+key+' match this historical process identity.','info')


    def copy_record(self,table):
        row=self.selected(table)
        if row:QApplication.clipboard().setText(json.dumps({k:v for k,v in row.items() if not k.startswith('_')},indent=2,ensure_ascii=True));self.notice('Evidence record copied.')

    def focus_search(self):
        key=NAVIGATION[self.nav.currentRow()][2]
        if key=='behavior':key=('behavior','processes','intel')[self.analysis_tabs.currentIndex()]
        if key=='reports':key='timeline' if self.report_tabs.currentIndex()==2 else ''
        if key in self.tables:self.tables[key].search.setFocus();self.tables[key].search.selectAll()


    @staticmethod
    def stamp(value):return pretty_time(value)

    def receive(self,state):
        if self.closing:return
        if 'error' in state:
            self.collection_error=state['error'];self.stats[3].update_value('Issue','Open monitoring details for the error')
            self.live_status.setText('Monitoring issue');self.nav.health_label.setText('Monitoring issue');self.health.setText(state['error'])
            self.tray_status_action.setText('Monitoring Status: Degraded')
            if self.tray_available:self.tray_icon.setToolTip('Sentinel - monitoring issue; open the window for details')
            self.notice(state['error'],'error');return
        if state.get('paused'):
            # Keep the last collected evidence on screen; a pause is a monitoring state,
            # not an empty snapshot.
            self.stats[3].update_value('Paused','Collection paused by user')
            self.live_status.setText('Monitoring paused');self.nav.health_label.setText('Monitoring paused')
            self.health.setText('Monitoring paused by user. Existing collected evidence remains available.')
            self.health.setToolTip('\n'.join(state.get('gaps',[])))
            self.tray_status_action.setText('Monitoring Status: Paused')
            self.tray_pause_action.setEnabled(False);self.tray_resume_action.setEnabled(True)
            if self.tray_available:self.tray_icon.setToolTip('Sentinel - monitoring paused')
            return
        self.collection_error=None;self.state=state;self.last_snapshot=state['time']
        ranked=sorted(state['processes'],key=lambda r:r['score'],reverse=True);self.risk_by_process={r['process_key']:r for r in ranked}
        self.stats[0].update_value(sum(bool(c.get('remote_ip')) for c in state['connections']),f"{len(state['connections'])} total sockets, including listeners")
        health=state.get('health') or {}
        drops=health.get('sysmon_events_dropped',0)+health.get('metadata_jobs_dropped',0)+health.get('metadata_results_dropped',0)
        failures=health.get('snapshot_failures',0)
        summary='Updated '+self.stamp(state['time'])
        if drops or failures:summary+=f' � {drops} queued item drops, {failures} failed snapshots since launch'
        self.health.setText(summary);self.health.setToolTip('\n'.join(state.get('gaps',[])))
        self.fill(self.tables['processes'],[([r['process']['name'],r['process']['pid'] if r['process']['pid'] is not None else '',r['process'].get('ppid') if r['process'].get('ppid') is not None else '',r['level'],r['score'],r['process']['signature'],r['process']['parent'],r['process']['path']],r) for r in ranked])
        findings=[]
        for r in ranked:
            if not r['indicators']:continue
            name=r['indicators'][0]['code'].replace('_',' ').capitalize()
            if len(r['indicators'])>1:name+=' + '+str(len(r['indicators'])-1)
            why='; '.join(i['explanation'] for i in r['indicators'])
            findings.append(([name,r['level'],r['confidence'],f"{r['process']['name']} (PID {r['process']['pid']})",why],r))
        self.fill(self.tables['behavior'],findings)
        self.render_connections();self.update_freshness()
        items=[i for i in state.get('notifications',[]) if i.get('level') in {'High','Critical'}]
        if self.config.native_notifications and self.tray_available and items:
            rank={'High':3,'Critical':4};item=max(items,key=lambda i:rank.get(i.get('level'),0));priority=rank[item['level']]
            now=time.time()
            # A higher-severity finding bypasses the rate limit; repeated lower-severity notices are grouped.
            if now-self.notification_last_sent>=60 or priority>self.notification_last_rank:
                self.notification_last_sent=now;self.notification_last_rank=priority;self.last_notification_id=item.get('id')
                reason=item.get('reason') or []
                detail=reason[0].get('explanation','Review the retained alert evidence.') if reason else 'Review the retained alert evidence.'
                title=(f"{len(items)} new High/Critical security alerts" if len(items)>1
                       else f"{'Escalated' if item.get('escalated') else 'New'} {item['level']} security alert")
                self.tray_icon.showMessage(title,
                    f"{item.get('process','Process')} (PID {item.get('pid')}) - {detail}",
                    QSystemTrayIcon.MessageIcon.Critical if item['level']=='Critical' else QSystemTrayIcon.MessageIcon.Warning,8000)


    def update_freshness(self):
        if self.closing:return
        restarted=self.engine.ensure_workers()
        self.refresh_tray_alert_menu()
        paused=self.engine.pause_event.is_set()
        if paused:
            if self.tray_available:self.tray_icon.setToolTip('Sentinel - monitoring paused')
            return
        if restarted:
            names=', '.join(restarted)
            self.health.setText('Restarted stopped worker: '+names+'. Waiting for telemetry.')
            self.stats[3].update_value('Restarting',names)
            self.live_status.setText('Restarting monitoring worker')
            self.nav.health_label.setText('Restarting monitoring worker')
            if self.tray_available:self.tray_icon.setToolTip('Sentinel - restarted worker; waiting for a fresh snapshot')
            self.notice('Monitoring restarted a stopped worker: '+names+'.','info')
        if not self.last_snapshot or self.collection_error:return
        age=max(0,int(time.time()-self.last_snapshot));stale=age>max(15,self.config.poll_seconds*3)
        title='Delayed' if stale else 'Active'
        self.stats[3].update_value(title,f'Latest snapshot {age}s ago')
        self.tray_status_action.setText(f'Monitoring Status: {title} � {age}s since snapshot')
        if self.tray_available:self.tray_icon.setToolTip(f"Sentinel - {'monitoring delayed' if stale else 'monitoring active'}; latest snapshot {age}s ago")
        self.live_status.setText(('Monitoring delayed' if stale else 'Monitoring active')+f' � {age}s ago');self.nav.health_label.setText('Monitoring delayed' if stale else 'Monitoring active')


    def refresh_history(self,*_):
        if self.closing or self.history_busy or self.pending>=2:return
        self.history_busy=True;start,end=self.dns_time_range()
        for key in ('alerts','timeline','dns','intel','recent'):self.tables[key].loading=True;self.tables[key].apply_filter()
        def work():
            db=None
            try:
                db=Store(self.directory/'sentinel.db')
                cutoff=db.db.execute("SELECT COALESCE(MAX(id),0) FROM events WHERE kind='sysmon_22'").fetchone()[0]
                dns=read_dns(db,start,end,max_event_id=cutoff,limit=2000)
                dns_for_connections=read_dns(db,max(0,time.time()-300),time.time(),max_event_id=cutoff,limit=5000)
                dns_total=db.db.execute("SELECT COUNT(*) FROM events WHERE kind='sysmon_22' AND time>=? AND time<=? AND id<=?",(start,end,cutoff)).fetchone()[0]
                dns_recent=db.db.execute("SELECT COUNT(*) FROM events WHERE kind='sysmon_22' AND time>=? AND time<=?",(end-900,end)).fetchone()[0]
                open_count=db.db.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
                return {'alerts':db.rows('alerts',limit=1000),'events':db.rows('events',limit=2000),'reps':db.rows('reputation',limit=1000),'alert_counts':dict(db.db.execute('SELECT level,COUNT(*) FROM alerts GROUP BY level').fetchall()),'dns':dns,'dns_for_connections':dns_for_connections,'dns_total':dns_total,'dns_recent':dns_recent,'dns_cutoff':cutoff,'dns_loaded_at':time.time(),'dns_range':(start,end),'open_alerts':open_count}
            except Exception as exc:return {'error':type(exc).__name__}
            finally:
                if db:db.close()
        self.job(work,self.apply_history,quiet=True)


    def apply_history(self,result,severity=None):
        self.history_busy=False
        if 'error' in result:
            for key in ('alerts','timeline','dns','intel','recent'):self.tables[key].loading=False;self.tables[key].set_empty('History unavailable',result['error'])
            self.notice('Local history unavailable: '+result['error'],'error');return
        self.history=result;alerts,events,reps=result['alerts'],result['events'],result['reps']
        def triage(a):
            payload=a['payload'];items=payload.get('indicators',[]);p=payload.get('process',{})
            remotes=sorted({str(i.get('evidence',{}).get('remote_ip') or i.get('evidence',{}).get('indicator')) for i in items if i.get('evidence',{}).get('remote_ip') or i.get('evidence',{}).get('indicator')})
            reason=items[0].get('explanation','') if items else payload.get('finding','')
            if len(items)>1:reason+=f" (+{len(items)-1} indicators)"
            return [a['level'],p.get('name') or 'Unavailable',', '.join(remotes) or '-',reason,self.stamp(a['last_seen']),a['status']],{**a,'_triage':True}
        self.fill(self.tables['alerts'],[triage(a) for a in alerts])
        recent=sorted((a for a in alerts if a['status']=='open'),key=lambda a:a['last_seen'],reverse=True)[:3]
        self.fill(self.tables['recent'],[([a['level'],a['payload'].get('process',{}).get('name','Unavailable'),a['payload'].get('finding','inconclusive'),self.stamp(a['last_seen'])],{**a,'_triage':True}) for a in recent])
        self.compact_overview('recent')
        self.fill(self.tables['timeline'],[([self.stamp(e['time']),e['kind'],e['payload'].get('source','local'),e['process_key'],json.dumps(e['payload'],ensure_ascii=True)[:240]],e) for e in events])
        current=self.event_type.currentText();types=sorted({e['kind'] for e in events})
        if [self.event_type.itemText(i) for i in range(1,self.event_type.count())]!=types:
            self.event_type.blockSignals(True);self.event_type.clear();self.event_type.addItems(['All event types']+types);self.event_type.setCurrentText(current if current in types else 'All event types');self.event_type.blockSignals(False);self.tables['timeline'].apply_filter()
        self.dns_records=enrich_dns(result.get('dns',[]),getattr(self,'risk_by_process',{}));self.dns_loaded_at=result.get('dns_loaded_at',time.time());self.dns_max_event_id=result.get('dns_cutoff',0);self.dns_total=result.get('dns_total',len(self.dns_records))
        self.dns_correlation_records=result.get('dns_for_connections',self.dns_records)
        dns_rows=[]
        for d in self.dns_records:
            who=(d['process_name'] or 'Unavailable')+(f" / {d['pid']}" if d['pid'] is not None else '')
            payload={**d['raw_event'],'_dns_record':d,'existing_rule_evidence':d['security_indicator']}
            status='Success (0)' if str(d['query_status'])=='0' else 'Code '+str(d['query_status']) if d['query_status'] is not None else 'Unavailable'
            dns_rows.append(([self.stamp(d['timestamp_epoch']),who,d['domain'],d['query_type'] or '-',d['response'] or 'Unavailable',status,'Repeated queries (heuristic)' if d['security_indicator'] else 'No domain verdict'],payload))
        self.fill(self.tables['dns'],dns_rows)
        self.dns_stamp.setText(f"{len(self.dns_records):,} / {self.dns_total:,} retained queries in this range � History read {self.stamp(self.dns_loaded_at)}")
        recent_dns=result.get('dns_recent',0)
        self.stats[1].update_value(recent_dns if recent_dns or self.config.sysmon_enabled else '-','Observed in last 15 minutes' if recent_dns or self.config.sysmon_enabled else 'Sysmon DNS is not enabled')
        self.open_alert_count=result.get('open_alerts',sum(a['status']=='open' for a in alerts));self.stats[2].update_value(self.open_alert_count,'Open alerts � suspicious is not confirmed')
        self.fill(self.tables['intel'],[([r['source'],r['indicator'],'Fresh' if r['expires']>time.time() else 'Expired',self.stamp(r['time']),self.stamp(r['expires']),json.dumps(r['payload'],ensure_ascii=True)],r) for r in reps])
        if 'time' in self.state:self.render_connections()
        # If the range changed while this read was in flight, immediately load the latest range.
        loaded_start,loaded_end=result.get('dns_range',(0,time.time()));seconds=self.dns_period.currentData()
        expected_start=loaded_end-seconds if seconds is not None else 0
        if abs(expected_start-loaded_start)>1:QTimer.singleShot(0,self.refresh_history)


    def job(self,fn,callback=None,quiet=False):
        if self.pending>=2:self.notice('Two background tasks are running. Try again after one finishes.','info');return False
        self.pending+=1;self.task_status.setText(f'{self.pending} background tasks')
        if not quiet:self.notice('Background investigation running.','info')
        future=self.pool.submit(fn);future.add_done_callback(lambda f:self.bridge.completed.emit(f,(callback,quiet)));return True

    def job_done(self,future,context):
        callback,quiet=context if isinstance(context,tuple) else (context,False)
        self.pending-=1;self.task_status.setText(f'{self.pending} background tasks')
        try:
            result=future.result()
            if not self.closing:
                if callback:callback(result)
                if not quiet and not (isinstance(result,dict) and (result.get('export_error') or result.get('snapshot_error'))):self.notice('Background task completed.')
        except Exception as exc:
            if not self.closing:self.history_busy=False;self.notice(str(exc)[:1000],'error')

    def notice(self,text,level='success'):
        self.notification_text.setText(str(text));self.notification.setProperty('level',level);self.notification.style().unpolish(self.notification);self.notification.style().polish(self.notification);self.notification.show();self.notice_timer.stop()
        if level!='error':self.notice_timer.start(6000)
        self.statusBar().showMessage(str(text),6000)

    def show_result(self,result,context=None):
        if isinstance(result,dict) and result.get('export_error'):
            self.export_status.setText('Export failed � '+result['export_error']);self.notice(result['export_error'],'error');return
        if isinstance(result,dict) and result.get('saved'):self.export_status.setText('Export complete � '+result['saved']);self.notice('Investigation report saved.');return
        if context is not None:self.result_record=context
        if self.result_record:self.inspector.set_record(self.result_record)
        self.inspector.show();self.adapt_inspector();self.inspector.show_result(result)

    def show_collection_limits(self):self.record_selected('overview',{'source':'Collector health','gaps':self.state.get('gaps',[]),'health_counters':self.state.get('health',{}),'last_snapshot':self.stamp(self.last_snapshot) if self.last_snapshot else 'Not yet observed','note':'Counters are cumulative since this application run. Zero queue drops do not prove that the source itself recorded every event. Collector activity is not proof of endpoint safety.'})

    def settings_changed(self,*_):
        if not self.syncing_settings:self.form_dirty=True;self.settings_status.setText('Unsaved changes � Save, then restart to apply.')

    def form_config(self):
        data={key:w.isChecked() if isinstance(w,QCheckBox) else w.value() if isinstance(w,(QSpinBox,QDoubleSpinBox)) else w.text() for key,w in self.setting_controls.items()}
        return Config(**data).validate()

    def settings_tab_changed(self,index):
        self.syncing_settings=True
        try:
            if index==2:self.config_text.setPlainText(json.dumps(asdict(self.form_config()),indent=2))
            elif self.previous_settings_tab==2:
                cfg=Config(**json.loads(self.config_text.toPlainText())).validate()
                for key,w in self.setting_controls.items():
                    value=getattr(cfg,key)
                    if isinstance(w,QCheckBox):w.setChecked(value)
                    elif isinstance(w,(QSpinBox,QDoubleSpinBox)):w.setValue(value)
                    else:w.setText(value)
        except (ValueError,TypeError) as exc:
            self.notice('Advanced configuration is invalid: '+str(exc),'error');self.settings_tabs.blockSignals(True);self.settings_tabs.setCurrentIndex(2);self.settings_tabs.blockSignals(False);index=2
        finally:self.previous_settings_tab=index;self.syncing_settings=False

    def save_settings(self):
        try:
            cfg=Config(**json.loads(self.config_text.toPlainText())).validate() if self.settings_tabs.currentIndex()==2 else self.form_config();cfg.save(self.directory/'config.json')
            self.syncing_settings=True;self.config_text.setPlainText(json.dumps(asdict(cfg),indent=2));self.syncing_settings=False;self.form_dirty=False
            self.settings_status.setText('Saved � Restart Sentinel to apply. Current monitoring continues.');self.notice('Settings saved. Restart Sentinel to apply.')
        except (TypeError,ValueError,OSError) as exc:self.syncing_settings=False;self.notice('Settings were not saved: '+str(exc),'error')

