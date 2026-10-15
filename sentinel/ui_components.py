from __future__ import annotations
import html
import json
from datetime import datetime

from PySide6.QtCore import Qt, Signal, QSize, QItemSelectionModel
from PySide6.QtGui import (QColor, QFont, QIcon, QPainter, QPainterPath, QPen,
    QPixmap)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QFrame, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMenu, QPushButton, QTableWidget,
    QTableWidgetItem, QTabWidget, QTextBrowser, QTextEdit, QVBoxLayout, QWidget)
from .ui_theme import COLORS


NAVIGATION = [
    ('MONITOR', 'Overview', 'overview', 'grid'),
    ('MONITOR', 'Network connections', 'connections', 'network'),
    ('MONITOR', 'DNS activity', 'dns', 'globe'),
    ('INVESTIGATE', 'Security alerts', 'alerts', 'bell'),
    ('INVESTIGATE', 'Threat analysis', 'behavior', 'shield'),
    ('SYSTEM', 'Reports', 'reports', 'report'),
    ('SYSTEM', 'Settings', 'settings', 'settings'),
]


def label(text='', name='secondary', wrap=False):
    widget = QLabel(text)
    widget.setTextFormat(Qt.PlainText)
    widget.setObjectName(name)
    widget.setWordWrap(wrap)
    widget.setMinimumWidth(0)
    return widget


def button(text, callback=None, primary=False, quiet=False):
    widget = QPushButton(text)
    widget.setCursor(Qt.PointingHandCursor)
    widget.setProperty('primary', primary)
    widget.setProperty('quiet', quiet)
    widget.setAutoDefault(False)
    if callback:
        widget.clicked.connect(callback)
    return widget


def line_icon(name, color='#929BA9', size=20):
    """Small original line icons, rendered at device-scalable sizes by Qt."""
    pix = QPixmap(size*2, size*2)
    pix.fill(Qt.transparent)
    pix.setDevicePixelRatio(2)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.scale(size/24, size/24)
    painter.setPen(QPen(QColor(color), 1.5, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    painter.setBrush(Qt.NoBrush)
    if name == 'grid':
        for x, y in ((4,4),(14,4),(4,14),(14,14)):
            painter.drawRoundedRect(x,y,6,6,1,1)
    elif name == 'network':
        painter.drawLine(6,7,18,7); painter.drawLine(12,7,12,17)
        painter.drawLine(5,17,19,17)
        for x,y in ((4,4),(16,4),(3,15),(10,15),(17,15)):
            painter.drawRect(x,y,4,4)
    elif name == 'process':
        painter.drawRoundedRect(5,5,14,14,2,2); painter.drawRect(9,9,6,6)
        for n in (8,12,16):
            painter.drawLine(n,2,n,5); painter.drawLine(n,19,n,22)
            painter.drawLine(2,n,5,n); painter.drawLine(19,n,22,n)
    elif name == 'globe':
        painter.drawEllipse(3,3,18,18); painter.drawEllipse(8,3,8,18); painter.drawLine(3,12,21,12)
    elif name == 'shield':
        path=QPainterPath(); path.moveTo(12,3); path.lineTo(20,6); path.lineTo(19,14)
        path.quadTo(17,19,12,22); path.quadTo(7,19,5,14); path.lineTo(4,6); path.closeSubpath(); painter.drawPath(path)
        painter.drawLine(12,8,12,13); painter.drawPoint(12,17)
    elif name == 'target':
        painter.drawEllipse(4,4,16,16); painter.drawEllipse(8,8,8,8)
        painter.drawLine(12,1,12,5); painter.drawLine(19,12,23,12); painter.drawLine(12,19,12,23); painter.drawLine(1,12,5,12)
    elif name == 'bell':
        path=QPainterPath(); path.moveTo(5,17); path.lineTo(7,14); path.lineTo(7,9); path.cubicTo(7,2,17,2,17,9); path.lineTo(17,14); path.lineTo(19,17); path.closeSubpath(); painter.drawPath(path); painter.drawArc(10,17,4,4,180*16,180*16)
    elif name == 'timeline':
        painter.drawLine(6,3,6,21)
        for n in (5,12,19):
            painter.drawEllipse(4,n-2,4,4); painter.drawLine(11,n,20,n)
    elif name == 'report':
        painter.drawRoundedRect(5,3,14,18,2,2)
        for n in (8,12,16):
            painter.drawLine(9,n,15,n)
    elif name == 'settings':
        for y,x in ((6,9),(12,16),(18,7)):
            painter.drawLine(3,y,21,y); painter.setBrush(QColor('#0E1116')); painter.drawEllipse(x-2,y-2,4,4); painter.setBrush(Qt.NoBrush)
    elif name == 'refresh':
        painter.drawArc(4,4,16,16,40*16,280*16); painter.drawLine(19,3,20,8); painter.drawLine(15,7,20,8)
    elif name == 'chevron':
        painter.drawLine(14,6,8,12); painter.drawLine(8,12,14,18)
    painter.end()
    return QIcon(pix)


class Sidebar(QFrame):
    currentRowChanged = Signal(int)
    collapsedChanged = Signal(bool)

    def __init__(self):
        super().__init__()
        self.setObjectName('sidebar')
        self.setFixedWidth(212)
        self.index = -1
        self.collapsed = False
        outer = QVBoxLayout(self); outer.setContentsMargins(12,20,12,14); outer.setSpacing(5)
        brand = QHBoxLayout(); brand.setSpacing(10)
        mark = label(); mark.setPixmap(line_icon('shield', '#75D6A2', 29).pixmap(29,29)); mark.setFixedSize(29,34)
        brand.addWidget(mark)
        self.brand_block = QWidget(); b = QVBoxLayout(self.brand_block); b.setContentsMargins(0,0,0,0); b.setSpacing(1)
        b.addWidget(label('SENTINEL','brand')); b.addWidget(label('ENDPOINT INVESTIGATION','brandCaption'))
        brand.addWidget(self.brand_block,1); outer.addLayout(brand); outer.addSpacing(25)
        self.buttons=[]; self.groups=[]
        for index,(group,title,key,icon) in enumerate(NAVIGATION):
            widget=button(title.replace('&','&&'), lambda checked=False,i=index: self.setCurrentRow(i))
            widget.setObjectName('nav'); widget.setIcon(line_icon(icon)); widget.setIconSize(QSize(18,18))
            widget.setCheckable(True); widget.setToolTip(title); widget.setAccessibleName(title)
            outer.addWidget(widget); self.buttons.append(widget)
        outer.addStretch(1)
        outer.addSpacing(15)
        self.health_label=label('Waiting for telemetry','muted',True); outer.addWidget(self.health_label)
        self.privacy_label=label('Local storage · Manual sharing','muted',True); outer.addWidget(self.privacy_label)
        self.collapse=button('Collapse sidebar',self.toggle,quiet=True); self.collapse.setIcon(line_icon('chevron')); outer.addWidget(self.collapse)

    def currentRow(self):
        return self.index

    def setCurrentRow(self,index):
        if not 0 <= index < len(self.buttons):
            return
        changed = self.index != index
        self.index=index
        for i,b in enumerate(self.buttons):
            b.setChecked(i==index)
        if changed:
            self.currentRowChanged.emit(index)

    def toggle(self):
        self.collapsed=not self.collapsed
        self.setFixedWidth(64 if self.collapsed else 212)
        self.brand_block.setVisible(not self.collapsed)
        for i,b in enumerate(self.buttons):
            b.setText('' if self.collapsed else NAVIGATION[i][1].replace('&','&&'))
        for group in self.groups:
            group.setVisible(not self.collapsed)
        for widget in (self.health_label,self.privacy_label):
            widget.setVisible(not self.collapsed)
        self.collapse.setText('' if self.collapsed else 'Collapse sidebar')
        self.collapse.setToolTip('Expand sidebar' if self.collapsed else 'Collapse sidebar')
        self.collapsedChanged.emit(self.collapsed)


class StatCard(QFrame):
    def __init__(self,title,note):
        super().__init__(); self.setObjectName('card')
        lay=QVBoxLayout(self); lay.setContentsMargins(16,12,16,12); lay.setSpacing(3)
        lay.addWidget(label(title,'statLabel'))
        self.value=label('—','statValue'); lay.addWidget(self.value)
        self.note=label(note,'statNote',True); lay.addWidget(self.note)
        self.setMinimumWidth(0)

    def update_value(self,value,note=None):
        self.value.setText(str(value))
        if note is not None:
            self.note.setText(note)


def stable_record(row):
    if row.get('id') is not None:
        return 'id:'+str(row['id'])
    p=row.get('process') or row.get('payload',{}).get('process',{})
    if 'local_ip' in row:
        return json.dumps([p.get('pid'),p.get('started'),row.get('protocol'),row.get('local_ip'),row.get('local_port'),row.get('remote_ip'),row.get('remote_port')])
    if row.get('process_key'):
        return row['process_key']
    if p:
        return f"{p.get('pid')}:{p.get('started')}"
    return json.dumps(row,sort_keys=True,default=str)


class EvidenceTable(QTableWidget):
    recordSelected=Signal(dict)
    selectionStateChanged=Signal(bool)
    copied=Signal(str)

    def __init__(self,columns,widths=None):
        super().__init__(0,len(columns))
        self.setHorizontalHeaderLabels(columns)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setSortingEnabled(True)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.ElideMiddle)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.horizontalHeader().setStretchLastSection(True)
        self.verticalHeader().hide(); self.verticalHeader().setDefaultSectionSize(35)
        self.setMinimumSize(0,120)
        self.search=QLineEdit(); self.search.setPlaceholderText('Search processes, addresses, or evidence…'); self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName('Search table records')
        self.setProperty('search',self.search)
        self.search.textChanged.connect(self.apply_filter)
        self.predicate=lambda row:True
        self.columns=columns
        for i,width in enumerate(widths or []):
            self.setColumnWidth(i,width)
        self.empty_title=label('Waiting for observations','sectionTitle')
        self.empty_text=label('Records appear here when the collector supplies data.','secondary',True)
        self.empty=QWidget(self.viewport()); self.empty.setObjectName('tableEmpty'); self.empty.setAttribute(Qt.WA_TransparentForMouseEvents)
        lay=QVBoxLayout(self.empty); lay.addStretch(); lay.addWidget(self.empty_title,0,Qt.AlignHCenter); lay.addWidget(self.empty_text,0,Qt.AlignHCenter); lay.addStretch()
        self.itemSelectionChanged.connect(self.selection_changed)
        self.cellClicked.connect(lambda *_: self.selection_changed())
        self.setContextMenuPolicy(Qt.CustomContextMenu); self.customContextMenuRequested.connect(self.context_menu)
        self.loading=False; self.last_empty=('No records yet','Monitoring will populate this table when observations are available.')

    def current_record(self):
        row=self.currentRow()
        return self.item(row,0).data(Qt.UserRole) if row>=0 and self.item(row,0) else {}

    def selection_changed(self):
        row=self.current_record()
        self.selectionStateChanged.emit(bool(row) and not self.isRowHidden(self.currentRow()))
        if row and not self.isRowHidden(self.currentRow()):
            self.recordSelected.emit(row)

    def set_rows(self,rows):
        prior={stable_record(self.item(i.row(),0).data(Qt.UserRole)) for i in self.selectionModel().selectedRows()}
        current=stable_record(self.current_record()) if self.current_record() else None
        sorting=self.horizontalHeader().sortIndicatorSection(); order=self.horizontalHeader().sortIndicatorOrder()
        self.blockSignals(True); self.setUpdatesEnabled(False); self.setSortingEnabled(False)
        self.clearContents(); self.setRowCount(len(rows))
        focus=None
        for i,(cells,payload) in enumerate(rows):
            for j,value in enumerate(cells):
                item=QTableWidgetItem(); item.setData(Qt.DisplayRole,'' if value is None else value)
                item.setToolTip(str(value)); item.setData(Qt.UserRole,payload if j==0 else None)
                col=self.columns[j].casefold()
                if any(v in col for v in ('pid','endpoint','address','path','ip','hash','identity','port')):
                    item.setFont(QFont('Consolas',10))
                if str(value) in COLORS and str(value) in ('Critical','High','Medium','Low','Informational'):
                    item.setForeground(QColor(COLORS[str(value)]))
                    font=item.font();font.setBold(True);item.setFont(font)
                if j==0 and payload.get('_risk',payload).get('score',0)>=35:
                    item.setForeground(QColor(COLORS.get(payload.get('_risk',payload).get('level'),'#D5B574')))
                self.setItem(i,j,item)
            key=stable_record(payload)
            if key in prior:
                for j in range(len(cells)):
                    self.item(i,j).setSelected(True)
            if key==current:
                focus=self.item(i,0)
        if focus:
            self.setCurrentItem(focus,QItemSelectionModel.NoUpdate)
        self.setSortingEnabled(True); self.sortItems(sorting,order)
        self.setUpdatesEnabled(True); self.blockSignals(False)
        self.loading=False; self.apply_filter()
        # Live refreshes must not unexpectedly open a closed inspector.

    def apply_filter(self,*_):
        text=self.search.text().casefold().strip()
        visible=0
        for i in range(self.rowCount()):
            row=self.item(i,0).data(Qt.UserRole) if self.item(i,0) else {}
            hay=' '.join(self.item(i,j).text() for j in range(self.columnCount()) if self.item(i,j)).casefold()
            match=(not text or text in hay) and self.predicate(row)
            self.setRowHidden(i,not match); visible+=int(match)
        title,body=self.last_empty
        if self.rowCount() and not visible:
            title,body='No matching records','Clear the search or change the filters to see more evidence.'
        if self.loading and not self.rowCount():
            title,body='Loading local history…','Reading retained evidence in the background.'
        self.empty_title.setText(title);self.empty_text.setText(body)
        self.empty.setVisible(visible==0)
        self.empty.setGeometry(self.viewport().rect())
        if hasattr(self,'count_label'):
            self.count_label.setText(f'{visible:,} / {self.rowCount():,} records')
        self.selectionStateChanged.emit(bool(self.current_record()) and not self.isRowHidden(self.currentRow()))

    def set_empty(self,title,body):
        self.last_empty=(title,body);self.apply_filter()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,'empty'):
            self.empty.setGeometry(self.viewport().rect())

    def copy_current_cell(self):
        if self.currentItem():
            QApplication.clipboard().setText(self.currentItem().text());self.copied.emit('Cell copied')

    def context_menu(self,point):
        item=self.itemAt(point)
        if not item:
            return
        self.setCurrentCell(item.row(),item.column())
        menu=QMenu(self)
        menu.addAction('Copy cell',self.copy_current_cell)
        menu.addAction('Copy complete record',lambda: QApplication.clipboard().setText(json.dumps(self.current_record(),indent=2,ensure_ascii=True)))
        menu.exec(self.viewport().mapToGlobal(point))

    def keyPressEvent(self,event):
        if event.modifiers() & Qt.ControlModifier and event.key()==Qt.Key_C:
            self.copy_current_cell();return
        super().keyPressEvent(event)


class TableSection(QFrame):
    def __init__(self,title,table):
        super().__init__();self.setObjectName('card');self.setMinimumWidth(0)
        layout=QVBoxLayout(self);layout.setContentsMargins(0,0,0,0);layout.setSpacing(0)
        head=QHBoxLayout();head.setContentsMargins(14,12,14,12)
        head.addWidget(label(title,'sectionTitle'));head.addStretch()
        self.header_layout=head
        table.count_label=label('0 records','muted');head.addWidget(table.count_label)
        layout.addLayout(head);layout.addWidget(table,1)


def pretty_time(value):
    try:
        return datetime.fromtimestamp(float(value)).astimezone().isoformat(timespec='seconds')
    except (ValueError,TypeError,OverflowError,OSError):
        return str(value or 'Unavailable')


class EvidencePanel(QFrame):
    closeRequested=Signal()
    visibilityChanged=Signal(bool)
    inspectRequested=Signal()
    processRequested=Signal()
    networkRequested=Signal()
    analysisRequested=Signal()
    ipRequested=Signal()

    def __init__(self):
        super().__init__();self.setObjectName('inspector');self.setMinimumWidth(0)
        self.record={}
        layout=QVBoxLayout(self);layout.setContentsMargins(14,14,14,12);layout.setSpacing(10)
        header=QHBoxLayout();header.addWidget(label('INVESTIGATION','eyebrow'));header.addStretch()
        self.close_button=button('Close',self.closeRequested.emit,quiet=True);self.close_button.setAccessibleName('Close investigation panel');header.addWidget(self.close_button);layout.addLayout(header)
        self.title=label('Evidence details','sectionTitle',True);layout.addWidget(self.title)
        self.subtitle=label('Select a record to begin.','secondary',True);layout.addWidget(self.subtitle)
        self.tabs=QTabWidget();layout.addWidget(self.tabs,1)
        self.summary=QTextBrowser();self.summary.setOpenExternalLinks(False);self.summary.setReadOnly(True)
        self.raw=QTextEdit();self.raw.setObjectName('code');self.raw.setReadOnly(True)
        self.result=QTextEdit();self.result.setObjectName('code');self.result.setReadOnly(True)
        self.tabs.addTab(self.summary,'Summary');self.tabs.addTab(self.raw,'Raw evidence');self.tabs.addTab(self.result,'Task result')
        actions=QHBoxLayout();actions.setSpacing(6)
        actions.addWidget(button('Copy record',lambda: QApplication.clipboard().setText(self.raw.toPlainText())))
        self.inspect=button('Inspect file',self.inspectRequested.emit);actions.addWidget(self.inspect);layout.addLayout(actions)
        context=QHBoxLayout();context.addWidget(button('Related process',self.processRequested.emit,quiet=True));context.addWidget(button('Connections',self.networkRequested.emit,quiet=True));layout.addLayout(context)
        self.analysis_button=button('Open Threat Analysis',self.analysisRequested.emit);layout.addWidget(self.analysis_button);self.analysis_button.hide()
        self.ip_button=button('Check this IP…',self.ipRequested.emit,quiet=True);layout.addWidget(self.ip_button);self.ip_button.hide()

    def set_record(self,row):
        self.record=row
        payload=row.get('payload',row)
        p=row.get('process') or payload.get('process',{})
        risk=row.get('_risk',payload)
        triage=row.get('_triage',False)
        self.analysis_button.setVisible(triage)
        self.ip_button.setVisible(bool(row.get('remote_ip')))
        self.title.setText(p.get('name') or row.get('kind') or row.get('indicator') or 'Evidence record')
        if row.get('_dns_record'):self.title.setText(row['_dns_record']['domain'])
        level=risk.get('level')
        self.subtitle.setText((f"{level} · Score {risk.get('score',0)} · Confidence {risk.get('confidence','unavailable')}" if level else 'Observed evidence · See source and collection limits'))
        self.subtitle.setStyleSheet('color:'+COLORS.get(level,'#929BA9'))
        self.raw.setPlainText(json.dumps({k:v for k,v in row.items() if not k.startswith('_')},indent=2,ensure_ascii=True))
        self.inspect.setEnabled(bool(p.get('path')))
        sections=[]
        def block(title,values):
            lines=''.join('<p style="margin:8px 0"><span style="color:#929BA9">'+html.escape(str(k))+'</span><br><span style="color:#E8ECF2">'+html.escape(str(v if v not in ('',None) else 'Unavailable'))+'</span></p>' for k,v in values)
            sections.append('<h3 style="color:#929BA9;font-size:11px;margin-top:18px">'+html.escape(title.upper())+'</h3>'+lines)
        if p and triage:
            block('Affected process',[('Process / PID',f"{p.get('name','Unavailable')} / {p.get('pid','Unavailable')}"),('Executable',p.get('path'))])
        elif p:
            block('Observed process',[('Process / PID',f"{p.get('name','Unavailable')} / {p.get('pid','Unavailable')}"),('Executable path',p.get('path')),('Started',pretty_time(p.get('started'))),('Parent / PID',f"{p.get('parent') or 'Unavailable'} / {p.get('ppid','Unavailable')}"),('Signature',p.get('signature')),('Signer',p.get('signer')),('SHA-256',p.get('sha256'))])
        if 'remote_ip' in row:
            block('Observed endpoint',[('Local',f"{row.get('local_ip')}:{row.get('local_port')}"),('Remote',f"{row.get('remote_ip') or 'Unavailable'}:{row.get('remote_port',0)}"),('Protocol / state',f"{row.get('protocol')} / {row.get('state')}"),('Direction',row.get('direction','unknown')),('Source',row.get('source')),('First observed',pretty_time(row.get('first_observed',row.get('time')))),('Observed duration',str(round(row.get('observed_duration_s',0),1))+' s (lower bound)')])
        if row.get('kind'):
            block('Event context',[('Event',row.get('kind')),('Timestamp',pretty_time(row.get('time'))),('Process identity',row.get('process_key')),('Source',payload.get('source','Local collection'))])
        if row.get('_dns_record'):
            d=row['_dns_record']
            block('DNS query',[('Domain',d['domain']),('Requesting process',f"{d['process_name'] or 'Unavailable'} / {d['pid'] if d['pid'] is not None else 'Unavailable'}"),('Query type',d['query_type']),('Response',d['response']),('Reported query status',d['query_status']),('Existing rule evidence',json.dumps(d['security_indicator'],ensure_ascii=True) if d['security_indicator'] else 'No domain verdict'),('Source',d['source']),('Visibility','Existing Sysmon observations only; encrypted DNS and process attribution can be incomplete.')])
        indicators=risk.get('indicators',[])
        if indicators and triage:
            block('Why it needs review',[('Reasons','; '.join(i.get('explanation','') for i in indicators)),('Last seen',pretty_time(row.get('last_seen',row.get('time')))),('Finding',risk.get('finding','inconclusive'))])
        elif indicators:
            for indicator in indicators:
                block(indicator.get('code','Indicator').replace('_',' '),[('Evidence type',indicator.get('kind','unavailable')),('Source',indicator.get('source')),('Reason',indicator.get('explanation')),('Score family / points',f"{indicator.get('group')} / {indicator.get('points')}"),('Supporting evidence',json.dumps(indicator.get('evidence',{}),ensure_ascii=True))])
        if risk.get('finding'):
            block('Assessment',[('Finding',risk['finding']),('Confidence',risk.get('confidence')),('Next steps',risk.get('recommendation')),('Limits',risk.get('limitations'))])
        if p.get('gaps'):
            block('Missing information',[('Collection gaps','; '.join(p['gaps']))])
        if not sections:
            block('Record',[('Source',payload.get('source',row.get('source','Local history'))),('Evidence',json.dumps(payload,ensure_ascii=True))])
        self.summary.setHtml('<body style="font-family:Segoe UI;color:#E8ECF2;font-size:12px">'+''.join(sections)+'</body>')
        self.tabs.setCurrentIndex(0)

    def show_result(self,result):
        self.result.setPlainText(json.dumps(result,indent=2,ensure_ascii=True));self.tabs.setCurrentWidget(self.result)

    def showEvent(self,event):
        super().showEvent(event);self.visibilityChanged.emit(True)

    def hideEvent(self,event):
        super().hideEvent(event);self.visibilityChanged.emit(False)
