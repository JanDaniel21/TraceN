"""Build the dashboard and connect its buttons to the network/report modules."""

import ipaddress
import copy
import queue
import smtplib
import socket
import threading
from datetime import datetime
from email.message import EmailMessage
from pathlib import Path

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
from .config import (
    ACCENT, APP_NAME, BG, COMMON_TCP_PORTS, GREEN, MUTED, PANEL, PANEL_ALT,
    RED, TEXT, UDP_PORTS,
)
from .models import Device
from .network import discover_devices, ping_host, scan_services
from .reporting import create_pdf_report


# Main window: owns the data that changes during the session and creates pages.
class TraceNApp(ctk.CTk):
    """Main window and coordinator for the app's screens and session data."""

    def __init__(self) -> None:
        # Set the window look, then create the shared state used by every page.
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1440x920")
        self.minsize(1120, 760)
        self.configure(fg_color=BG)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.devices: dict[str, Device] = {}
        self.audit_results_by_ip: dict[str, tuple[list[int], list[int]]] = {}
        self.events: list[tuple[datetime, str, str]] = []
        self.protocol_totals = {"TCP": 0, "UDP": 0}
        self.events_queue: queue.Queue[tuple[str, tuple]] = queue.Queue()
        self.selected_ip: str | None = None
        self.monitoring = False
        self.refresh_ms = 5000
        self.latency_threshold = 150.0
        self.loss_threshold = 20.0
        self.last_alert_state: dict[str, bool] = {}
        self.smtp_config: dict[str, str] | None = None
        self.table_rows: dict[str, tuple[ctk.CTkLabel, ...]] = {}

        self._build_shell()
        self.after(100, self._process_queue)
        self._log("Ready", "Start a subnet scan to discover local devices.")

    # Shell builders: draw the sidebar, top controls, and each main page.
    def _build_shell(self) -> None:
        """Create the fixed sidebar and place the shared page area beside it."""
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.sidebar = ctk.CTkFrame(self, width=220, fg_color="#0d1728", corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)

        ctk.CTkLabel(self.sidebar, text="TN", font=ctk.CTkFont(size=18, weight="bold"),
                     width=42, height=42, corner_radius=12, fg_color=ACCENT,
                     text_color="#07111e").pack(anchor="w", padx=22, pady=(24, 8))
        ctk.CTkLabel(self.sidebar, text="TraceN", font=ctk.CTkFont(size=18, weight="bold"),
                     text_color=TEXT).pack(anchor="w", padx=22)
        ctk.CTkLabel(self.sidebar, text="LOCAL NETWORK VISIBILITY", font=ctk.CTkFont(size=10, weight="bold"),
                     text_color=MUTED).pack(anchor="w", padx=22, pady=(3, 28))

        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        for key, label in (("Monitor", "◉   Monitor"), ("Analytics", "⌁   Analytics"),
                           ("Security", "⛨   Security audit"), ("Reports", "▤   Reports")):
            button = ctk.CTkButton(self.sidebar, text=label, anchor="w", height=44,
                                   corner_radius=10, fg_color="transparent", hover_color=PANEL_ALT,
                                   text_color=MUTED, command=lambda page=key: self._show_page(page))
            button.pack(fill="x", padx=12, pady=3)
            self.nav_buttons[key] = button

        ctk.CTkFrame(self.sidebar, height=1, fg_color="#26354b").pack(fill="x", padx=20, pady=(25, 16))
        self.sidebar_status = ctk.CTkLabel(self.sidebar, text="●  Disconnected", text_color=MUTED,
                                           font=ctk.CTkFont(size=12))
        self.sidebar_status.pack(anchor="w", padx=22)
        ctk.CTkLabel(self.sidebar, text="Discovery is limited to your\nlocal IPv4 subnet.",
                     justify="left", text_color="#73859c", font=ctk.CTkFont(size=11)).pack(anchor="w", padx=22, pady=(8, 0))

        self.main = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.main.grid(row=0, column=1, sticky="nsew", padx=28, pady=24)
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(1, weight=1)
        self._build_header()

        self.pages: dict[str, ctk.CTkFrame] = {}
        self.pages["Monitor"] = self._build_monitor_page()
        self.pages["Analytics"] = self._build_analytics_page()
        self.pages["Security"] = self._build_security_page()
        self.pages["Reports"] = self._build_reports_page()
        self._show_page("Monitor")

    def _build_header(self) -> None:
        """Draw the title and the two actions available from every page."""
        header = ctk.CTkFrame(self.main, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 22))
        header.grid_columnconfigure(0, weight=1)
        title_block = ctk.CTkFrame(header, fg_color="transparent")
        title_block.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(title_block, text="Network overview", font=ctk.CTkFont(size=27, weight="bold"),
                     text_color=TEXT).pack(anchor="w")
        ctk.CTkLabel(title_block, text="Discover devices and keep an eye on local connectivity.",
                     font=ctk.CTkFont(size=13), text_color=MUTED).pack(anchor="w", pady=(3, 0))
        self.scan_button = ctk.CTkButton(header, text="⌕  Scan subnet", width=142, height=40,
                                         fg_color=ACCENT, text_color="#07111e", hover_color="#77b8ff",
                                         font=ctk.CTkFont(weight="bold"), command=self.scan_subnet)
        self.scan_button.grid(row=0, column=1, padx=(10, 8))
        self.monitor_button = ctk.CTkButton(header, text="▶  Start monitoring", width=165, height=40,
                                            fg_color=PANEL_ALT, hover_color="#263a58",
                                            command=self.toggle_monitoring)
        self.monitor_button.grid(row=0, column=2)

    def _card(self, parent: ctk.CTkFrame, title: str, value: str = "—", color: str = TEXT) -> tuple[ctk.CTkFrame, ctk.CTkLabel]:
        """Create one reusable summary card and return its changing value label."""
        frame = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=14)
        ctk.CTkLabel(frame, text=title.upper(), text_color=MUTED,
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=16, pady=(14, 5))
        label = ctk.CTkLabel(frame, text=value, text_color=color,
                             font=ctk.CTkFont(size=17, weight="bold"))
        label.pack(anchor="w", padx=16, pady=(0, 14))
        return frame, label

    def _section(self, parent: ctk.CTkFrame, title: str, subtitle: str | None = None) -> ctk.CTkFrame:
        """Create a reusable panel with a title and optional helper text."""
        section = ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=14)
        heading = ctk.CTkFrame(section, fg_color="transparent")
        heading.pack(fill="x", padx=18, pady=(16, 10))
        ctk.CTkLabel(heading, text=title, font=ctk.CTkFont(size=15, weight="bold"), text_color=TEXT).pack(anchor="w")
        if subtitle:
            ctk.CTkLabel(heading, text=subtitle, font=ctk.CTkFont(size=11), text_color=MUTED).pack(anchor="w", pady=(3, 0))
        return section

    # The Monitor page follows the supplied sketch: metric cards, device rows, log.
    def _build_monitor_page(self) -> ctk.CTkFrame:
        """Build the summary cards, device list, and event log."""
        page = ctk.CTkFrame(self.main, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)
        self.metric_values: dict[str, ctk.CTkLabel] = {}
        metrics = ctk.CTkFrame(page, fg_color="transparent")
        metrics.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        metrics.grid_columnconfigure((0, 1, 2, 3, 4, 5), weight=1, uniform="metric")
        for i, (key, name) in enumerate((("hostname", "Host name"), ("ip", "IP address"), ("mac", "MAC address"),
                                        ("avg", "Average latency"), ("range", "Min–max latency"), ("loss", "Packet loss"))):
            card, value = self._card(metrics, name, "—")
            card.grid(row=0, column=i, padx=(0 if i == 0 else 8, 0), sticky="ew")
            self.metric_values[key] = value

        upper = ctk.CTkFrame(page, fg_color="transparent")
        upper.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        upper.grid_columnconfigure(0, weight=1)
        devices = self._section(upper, "Discovered devices", "Select a device to inspect its live link quality.")
        devices.grid(row=0, column=0, sticky="ew")
        table = ctk.CTkFrame(devices, fg_color="transparent")
        table.pack(fill="x", padx=14, pady=(0, 14))
        table.grid_columnconfigure(0, weight=1)
        table.grid_columnconfigure(1, weight=0, minsize=160)
        table.grid_columnconfigure(2, weight=0, minsize=125)
        self.table_header = table
        self._draw_table_header()
        self.table_body = ctk.CTkScrollableFrame(page, fg_color=PANEL, corner_radius=14,
                                                label_text="", height=205)
        self.table_body.grid(row=2, column=0, sticky="nsew", pady=(0, 14))
        self.table_body.grid_columnconfigure((0, 1, 2), weight=1)

        log_section = self._section(page, "Activity log", "Discovery, connectivity changes, and security audit events.")
        log_section.grid(row=3, column=0, sticky="ew")
        self.log_box = ctk.CTkTextbox(log_section, height=120, fg_color="#0e1828", text_color=TEXT,
                                      font=ctk.CTkFont(family="Consolas", size=11), corner_radius=10)
        self.log_box.pack(fill="x", padx=14, pady=(0, 14))
        self.log_box.configure(state="disabled")
        return page

    def _draw_table_header(self) -> None:
        for widget in self.table_header.winfo_children():
            widget.destroy()
        labels = ((0, "DEVICE"), (1, "RESPONSE TIME (PING)"), (2, "PACKET LOSS"))
        for col, text in labels:
            ctk.CTkLabel(self.table_header, text=text, text_color=MUTED,
                         font=ctk.CTkFont(size=10, weight="bold"), anchor="w").grid(
                             row=0, column=col, sticky="ew", padx=10, pady=(2, 8))

    # Analytics draws graphs inside the app using Matplotlib canvases.
    def _build_analytics_page(self) -> ctk.CTkFrame:
        """Build the latency graph and protocol summary chart."""
        page = ctk.CTkFrame(self.main, fg_color="transparent")
        page.grid_columnconfigure((0, 1), weight=1)
        page.grid_rowconfigure(0, weight=1)
        latency_section = self._section(page, "Latency history", "Selected device response time over recent checks.")
        latency_section.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.latency_figure = Figure(figsize=(6.2, 4.0), dpi=100, facecolor=PANEL)
        self.latency_ax = self.latency_figure.add_subplot(111)
        self._style_axis(self.latency_ax)
        self.latency_canvas = FigureCanvasTkAgg(self.latency_figure, master=latency_section)
        self.latency_canvas.get_tk_widget().pack(fill="both", expand=True, padx=12, pady=(0, 12))

        protocol_section = self._section(page, "Service protocol split", "Counts of open common TCP and UDP services from audits.")
        protocol_section.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        self.protocol_figure = Figure(figsize=(5.2, 4.0), dpi=100, facecolor=PANEL)
        self.protocol_ax = self.protocol_figure.add_subplot(111)
        self.protocol_canvas = FigureCanvasTkAgg(self.protocol_figure, master=protocol_section)
        self.protocol_canvas.get_tk_widget().pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self._update_charts()
        return page

    # Security page accepts one target at a time and shows findings and advice.
    def _build_security_page(self) -> ctk.CTkFrame:
        """Build the input and text area used to run and review an audit."""
        page = ctk.CTkFrame(self.main, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(2, weight=1)
        intro = self._section(page, "Local service audit", "Check a discovered device for a short list of commonly exposed TCP services.")
        intro.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        bar = ctk.CTkFrame(intro, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=(0, 16))
        self.audit_target = ctk.CTkEntry(bar, placeholder_text="Device IPv4 address", width=220)
        self.audit_target.pack(side="left", padx=(0, 8))
        self.audit_button = ctk.CTkButton(bar, text="Run service audit", command=self.run_audit)
        self.audit_button.pack(side="left")
        ctk.CTkLabel(bar, text="Checks 15 common ports with a short connection timeout.",
                     text_color=MUTED, font=ctk.CTkFont(size=11)).pack(side="left", padx=14)
        self.audit_results = self._section(page, "Findings", "Open services are reported with a practical next step.")
        self.audit_results.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        self.audit_text = ctk.CTkTextbox(self.audit_results, height=180, fg_color="#0e1828", text_color=TEXT,
                                         font=ctk.CTkFont(size=12), corner_radius=10)
        self.audit_text.pack(fill="x", padx=14, pady=(0, 14))
        self.audit_text.insert("end", "Choose a device on the Monitor page, then run an audit.\n")
        self.audit_text.configure(state="disabled")
        note = ctk.CTkFrame(page, fg_color=PANEL, corner_radius=14)
        note.grid(row=2, column=0, sticky="nsew")
        ctk.CTkLabel(note, text="Scope", font=ctk.CTkFont(size=14, weight="bold"), text_color=TEXT).pack(anchor="w", padx=18, pady=(18, 6))
        ctk.CTkLabel(note, text="The audit uses TCP connection checks and optional Scapy UDP probes against the target address you enter. It does not exploit services or change device settings. Run audits only on networks you are authorized to assess.",
                     wraplength=760, justify="left", text_color=MUTED).pack(anchor="w", padx=18, pady=(0, 18))
        return page

    # Reports page collects output and temporary SMTP settings from the user.
    def _build_reports_page(self) -> ctk.CTkFrame:
        """Build PDF export controls and email alert settings."""
        page = ctk.CTkFrame(self.main, fg_color="transparent")
        page.grid_columnconfigure(0, weight=1)
        report = self._section(page, "Export a network snapshot", "Create a timestamped PDF for administrative review.")
        report.grid(row=0, column=0, sticky="ew")
        details = ctk.CTkFrame(report, fg_color="transparent")
        details.pack(fill="x", padx=18, pady=(0, 18))
        self.report_path = ctk.CTkEntry(details, placeholder_text="Output folder (defaults to this project)", width=370)
        self.report_path.pack(side="left", padx=(0, 10))
        ctk.CTkButton(details, text="Export PDF report", command=self.export_pdf).pack(side="left")
        self.email_report_button = ctk.CTkButton(
            details, text="Email PDF report", command=self.email_pdf_report
        )
        self.email_report_button.pack(side="left", padx=(8, 0))
        self.report_status = ctk.CTkLabel(report, text="Reports include device metrics, recent events, and the latest port audit results.",
                                          text_color=MUTED, anchor="w")
        self.report_status.pack(fill="x", padx=18, pady=(0, 18))

        alerts = self._section(page, "Email alerts", "Send one email when a device crosses a monitoring threshold. Settings remain in memory until the app closes.")
        alerts.grid(row=1, column=0, sticky="ew", pady=(14, 0))
        form = ctk.CTkFrame(alerts, fg_color="transparent")
        form.pack(fill="x", padx=18, pady=(0, 10))
        self.smtp_entries: dict[str, ctk.CTkEntry] = {}
        fields = (("host", "SMTP host", "smtp.gmail.com"), ("port", "Port", "587"),
                  ("sender", "Sender address", "your Gmail address"),
                  ("recipient", "Recipient address", "where test/alerts should go"),
                  ("username", "Username (required for Gmail)", "Gmail address for SMTP login"),
                  ("password", "App password / SMTP password", "Enter it in the app"))
        for index, (key, label, placeholder) in enumerate(fields):
            row, col = divmod(index, 3)
            field_box = ctk.CTkFrame(form, fg_color="transparent")
            field_box.grid(row=row, column=col, sticky="ew", padx=(0, 10), pady=5)
            form.grid_columnconfigure(col, weight=1)
            ctk.CTkLabel(field_box, text=label, text_color=MUTED, font=ctk.CTkFont(size=10)).pack(anchor="w", pady=(0, 4))
            entry = ctk.CTkEntry(field_box, placeholder_text=placeholder,
                                 show="•" if key == "password" else "")
            entry.pack(fill="x")
            if key in {"host", "port"}:
                entry.insert(0, placeholder)
            self.smtp_entries[key] = entry
        footer = ctk.CTkFrame(alerts, fg_color="transparent")
        footer.pack(fill="x", padx=18, pady=(0, 16))
        ctk.CTkButton(footer, text="Save email settings", command=self.save_smtp_settings).pack(side="left")
        ctk.CTkButton(footer, text="Send test email", command=self.send_test_email).pack(side="left", padx=(8, 0))
        self.smtp_status = ctk.CTkLabel(footer, text="Email alerts are not configured.", text_color=MUTED)
        self.smtp_status.pack(side="left", fill="x", expand=True, padx=12)
        self.smtp_status.configure(wraplength=850, justify="left", anchor="w")
        return page

    # Shared display helpers switch pages and keep the chart colors consistent.
    def _show_page(self, name: str) -> None:
        for page in self.pages.values():
            page.grid_forget()
        self.pages[name].grid(row=1, column=0, sticky="nsew")
        for key, button in self.nav_buttons.items():
            button.configure(fg_color="#1b2d46" if key == name else "transparent",
                             text_color=TEXT if key == name else MUTED)

    @staticmethod
    def _style_axis(axis) -> None:
        axis.set_facecolor(PANEL)
        axis.tick_params(colors=MUTED, labelsize=9)
        for spine in axis.spines.values():
            spine.set_color("#2a3b52")
        axis.grid(color="#27374e", alpha=0.65, linewidth=0.7)

    # Event handling: background threads send messages here for safe UI updates.
    def _log(self, status: str, description: str) -> None:
        now = datetime.now()
        self.events.insert(0, (now, status, description))
        self.events = self.events[:300]
        if hasattr(self, "log_box"):
            stamp = now.strftime("%Y-%m-%d %H:%M:%S")
            self.log_box.configure(state="normal")
            self.log_box.insert("1.0", f"{stamp}   {status:<12} {description}\n")
            self.log_box.configure(state="disabled")

    def _process_queue(self) -> None:
        """Apply worker-thread results on the UI thread, then check again soon."""
        try:
            while True:
                action, args = self.events_queue.get_nowait()
                if action == "devices":
                    self._set_devices(args[0])
                elif action == "ping":
                    self._apply_ping(args[0], args[1])
                elif action == "audit":
                    self._apply_audit(args[0], args[1], args[2], args[3])
                elif action == "status":
                    self._log(args[0], args[1])
                elif action == "email_test":
                    success, message = args
                    self.smtp_status.configure(text=message, text_color=GREEN if success else RED)
                    self._log("Email test" if success else "Email error", message)
                elif action == "email_report":
                    success, message = args
                    self.email_report_button.configure(state="normal", text="Email PDF report")
                    self.report_status.configure(text=message, text_color=GREEN if success else RED)
                    self._log("Report email" if success else "Report email error", message)
                elif action == "busy":
                    args[0].configure(state=args[1], text=args[2])
        except queue.Empty:
            pass
        self.after(100, self._process_queue)

    # Device presentation: turn discovery results into Device objects and rows.
    def _set_devices(self, items: list[tuple[str, str]]) -> None:
        """Add new hosts from discovery and refresh the selected-device view."""
        for ip, mac in items:
            if ip not in self.devices:
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except (OSError, socket.herror):
                    hostname = "Unknown"
                self.devices[ip] = Device(ip=ip, mac=mac, hostname=hostname)
            elif mac != "Unknown":
                self.devices[ip].mac = mac
        self._render_device_rows()
        self.sidebar_status.configure(text=f"●  {len(self.devices)} devices discovered", text_color=GREEN)
        self._log("Discovery", f"Subnet scan found {len(items)} responding device(s).")
        if self.devices and self.selected_ip not in self.devices:
            self._select_device(next(iter(self.devices)))

    def _render_device_rows(self) -> None:
        """Rebuild the table so its displayed values match the current device data."""
        for child in self.table_body.winfo_children():
            child.destroy()
        self.table_rows.clear()
        for row, device in enumerate(sorted(self.devices.values(), key=lambda d: tuple(int(x) for x in d.ip.split(".")))):
            bg = "#1c2d46" if device.ip == self.selected_ip else ("#101b2b" if row % 2 else PANEL)
            name = ctk.CTkLabel(self.table_body, text=f"●  {device.hostname}\n    {device.ip}",
                                text_color=TEXT, anchor="w", justify="left", fg_color=bg,
                                height=48, corner_radius=8, font=ctk.CTkFont(size=12))
            latency = ctk.CTkLabel(self.table_body, text=f"{device.latency_ms:.1f} ms" if device.latency_ms is not None else "—",
                                   text_color=TEXT, anchor="w", fg_color=bg, height=48, corner_radius=8)
            loss = ctk.CTkLabel(self.table_body, text=f"{device.packet_loss:.0f}%" if device.sent else "—",
                                text_color=RED if device.packet_loss >= self.loss_threshold else GREEN,
                                anchor="w", fg_color=bg, height=48, corner_radius=8)
            for col, widget in enumerate((name, latency, loss)):
                widget.grid(row=row, column=col, sticky="ew", padx=4, pady=3)
                widget.bind("<Button-1>", lambda _e, ip=device.ip: self._select_device(ip))
            self.table_rows[device.ip] = (name, latency, loss)

    def _select_device(self, ip: str) -> None:
        """Copy one device's values into the cards and chart selection."""
        self.selected_ip = ip
        device = self.devices[ip]
        self.metric_values["hostname"].configure(text=device.hostname)
        self.metric_values["ip"].configure(text=ip)
        self.metric_values["mac"].configure(text=device.mac)
        self.metric_values["avg"].configure(text=f"{device.average_latency:.1f} ms" if device.average_latency is not None else "—")
        self.metric_values["range"].configure(text=device.min_max)
        self.metric_values["loss"].configure(text=f"{device.packet_loss:.1f}%" if device.sent else "—")
        self.audit_target.delete(0, "end")
        self.audit_target.insert(0, ip)
        self._render_device_rows()
        self._update_charts()

    # Network actions run in worker threads so a scan or ping cannot freeze the UI.
    def scan_subnet(self) -> None:
        """Disable the scan button and delegate discovery to a worker thread."""
        self.scan_button.configure(state="disabled", text="Scanning…")
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self) -> None:
        """Run subnet discovery and put results in the queue for the UI thread."""
        try:
            found, notice = discover_devices()
            if notice:
                self.events_queue.put(("status", ("Discovery", notice)))
            self.events_queue.put(("devices", (found,)))
        except Exception as exc:
            self.events_queue.put(("status", ("Scan error", str(exc))))
        finally:
            self.events_queue.put(("busy", (self.scan_button, "normal", "⌕  Scan subnet")))

    # Monitoring sends periodic pings and updates metrics when worker replies arrive.
    def toggle_monitoring(self) -> None:
        """Start or stop the repeating ping cycle."""
        if not self.devices:
            self._log("Monitor", "Scan the local subnet before starting continuous checks.")
            return
        self.monitoring = not self.monitoring
        if self.monitoring:
            self.monitor_button.configure(text="■  Stop monitoring", fg_color="#5a2431", hover_color="#71303f")
            self.sidebar_status.configure(text="●  Monitoring", text_color=GREEN)
            self._log("Monitor", f"Started checks every {self.refresh_ms // 1000} seconds.")
            self._monitor_tick()
        else:
            self.monitor_button.configure(text="▶  Start monitoring", fg_color=PANEL_ALT, hover_color="#263a58")
            self.sidebar_status.configure(text=f"●  {len(self.devices)} devices discovered", text_color=MUTED)
            self._log("Monitor", "Continuous checks stopped.")

    def _monitor_tick(self) -> None:
        """Start one ping worker per known device and schedule the next cycle."""
        if not self.monitoring:
            return
        for ip in list(self.devices):
            threading.Thread(target=self._ping_worker, args=(ip,), daemon=True).start()
        self.after(self.refresh_ms, self._monitor_tick)

    def _ping_worker(self, ip: str) -> None:
        """Ping one host away from the UI thread, then return its result in queue."""
        latency = ping_host(ip)
        self.events_queue.put(("ping", (ip, latency)))

    def _apply_ping(self, ip: str, latency: float | None) -> None:
        """Update history, summary metrics, event state, and threshold alerts."""
        device = self.devices.get(ip)
        if device is None:
            return
        device.sent += 1
        if latency is None:
            device.lost += 1
            device.consecutive_failures += 1
        else:
            device.consecutive_failures = 0
        device.latency_ms = latency
        device.history.append((datetime.now(), latency))
        device.history = device.history[-120:]
        is_alert = (device.consecutive_failures >= 3 or
                    (latency is not None and latency >= self.latency_threshold) or
                    (len(device.history) >= 5 and device.packet_loss >= self.loss_threshold))
        previous = self.last_alert_state.get(ip, False)
        if is_alert and not previous:
            reason = "unreachable" if latency is None else f"latency {latency:.1f} ms / loss {device.packet_loss:.0f}%"
            self._log("Alert", f"{device.hostname} ({ip}) crossed a monitoring threshold: {reason}.")
            if self.smtp_config:
                threading.Thread(target=self._send_alert_email, args=(ip, device.hostname, reason), daemon=True).start()
        elif previous and not is_alert:
            self._log("Recovered", f"{device.hostname} ({ip}) returned within monitoring thresholds.")
        self.last_alert_state[ip] = is_alert
        self._render_device_rows()
        if self.selected_ip == ip:
            self._select_device(ip)
        self._update_charts()

    # Email alert settings are kept in memory; credentials are not written to files.
    def save_smtp_settings(self) -> bool:
        values = {key: entry.get().strip() for key, entry in self.smtp_entries.items()}
        try:
            port = int(values["port"])
            if not 1 <= port <= 65535:
                raise ValueError
            if not values["host"] or "@" not in values["sender"] or "@" not in values["recipient"]:
                raise ValueError
        except ValueError:
            self.smtp_status.configure(text="Enter a valid host, port, sender, and recipient.", text_color=RED)
            return False
        if values["host"].lower() == "smtp.gmail.com":
            if not values["username"] or not values["password"]:
                self.smtp_status.configure(
                    text="Gmail requires a username and App Password. Enter your Gmail address as the username.",
                    text_color=RED,
                )
                return False
            if values["username"].lower() != values["sender"].lower():
                self.smtp_status.configure(
                    text="For Gmail, use the same address for Username and Sender (unless Sender is a verified Gmail alias).",
                    text_color=RED,
                )
                return False
        self.smtp_config = values
        self.smtp_config["port"] = str(port)
        self.smtp_status.configure(text="Settings saved for this session. Send a test email to verify them.", text_color=GREEN)
        self._log("Alerts", "SMTP alert settings saved in memory for this session.")
        return True

    def send_test_email(self) -> None:
        """Validate the form and send a test message without blocking the GUI."""
        if not self.save_smtp_settings():
            return
        self.smtp_status.configure(text="Sending test email…", text_color=MUTED)
        threading.Thread(target=self._send_test_email_worker, daemon=True).start()

    def _send_test_email_worker(self) -> None:
        """Deliver a test email in the background and report its result to the UI."""
        config = self.smtp_config
        if not config:
            self.events_queue.put(("email_test", (False, "Save valid email settings first.")))
            return
        message = EmailMessage()
        message["Subject"] = f"{APP_NAME}: test email"
        message["From"] = config["sender"]
        message["To"] = config["recipient"]
        message.set_content("This is a test message from TraceN. Email delivery is configured.")
        try:
            self._deliver_email(config, message)
            self.events_queue.put(("email_test", (True, f"Test email sent to {config['recipient']}.")))
        except Exception as exc:
            self.events_queue.put(("email_test", (False, f"Test email failed: {exc}")))

    @staticmethod
    def _deliver_email(config: dict[str, str], message: EmailMessage) -> None:
        """Connect securely to the configured SMTP server and send one message."""
        port = int(config["port"])
        if port == 465:
            with smtplib.SMTP_SSL(config["host"], port, timeout=10) as server:
                if config["username"]:
                    server.login(config["username"], config["password"])
                server.send_message(message)
        else:
            with smtplib.SMTP(config["host"], port, timeout=10) as server:
                server.starttls()
                if config["username"]:
                    server.login(config["username"], config["password"])
                server.send_message(message)

    def _send_alert_email(self, ip: str, hostname: str, reason: str) -> None:
        config = self.smtp_config
        if not config:
            return
        message = EmailMessage()
        message["Subject"] = f"{APP_NAME}: device alert for {hostname}"
        message["From"] = config["sender"]
        message["To"] = config["recipient"]
        message.set_content(
            f"{hostname} ({ip}) crossed a network monitoring threshold: {reason}.\n"
            f"Reported by {socket.gethostname()} at {datetime.now():%Y-%m-%d %H:%M:%S}."
        )
        try:
            self._deliver_email(config, message)
            self.events_queue.put(("status", ("Email", f"Sent a device alert for {hostname} ({ip}).")))
        except Exception as exc:
            self.events_queue.put(("status", ("Email error", f"Could not send alert email: {exc}")))

    # Security audit actions validate the target, scan it, and render findings.
    def run_audit(self) -> None:
        target = self.audit_target.get().strip()
        try:
            ipaddress.IPv4Address(target)
        except ipaddress.AddressValueError:
            self._log("Audit", "Enter a valid IPv4 address before starting the audit.")
            return
        self.audit_button.configure(state="disabled", text="Checking…")
        threading.Thread(target=self._audit_worker, args=(target,), daemon=True).start()

    def _audit_worker(self, target: str) -> None:
        open_ports, open_udp, udp_notice = scan_services(target)
        if udp_notice:
            self.events_queue.put(("status", ("UDP audit", udp_notice)))
        self.events_queue.put(("audit", (target, open_ports, open_udp, None)))

    def _apply_audit(self, target: str, open_ports: list[int], open_udp: list[int], error: str | None) -> None:
        """Display audit results and update the chart/report data."""
        self.audit_button.configure(state="normal", text="Run service audit")
        if error:
            self._log("Audit error", error)
            return
        if target in self.devices:
            self.devices[target].open_tcp = open_ports
            self.devices[target].open_udp = open_udp
        self.audit_results_by_ip[target] = (open_ports, open_udp)
        self.protocol_totals["TCP"] = sum(len(tcp) for tcp, _udp in self.audit_results_by_ip.values())
        self.protocol_totals["UDP"] = sum(len(udp) for _tcp, udp in self.audit_results_by_ip.values())
        self.audit_text.configure(state="normal")
        self.audit_text.delete("1.0", "end")
        if not open_ports:
            self.audit_text.insert("end", f"No common TCP services responded on {target}.\n")
        for port in open_ports:
            service, advice = COMMON_TCP_PORTS[port]
            self.audit_text.insert("end", f"PORT {port:<5} {service}\n{advice}\n\n")
        for port in open_udp:
            self.audit_text.insert("end", f"UDP {port:<5} {UDP_PORTS[port]} responded to a probe. Verify that this service is required and restricted to trusted clients.\n\n")
        self.audit_text.configure(state="disabled")
        self._log("Audit", f"Completed service audit of {target}: {len(open_ports)} TCP service(s), {len(open_udp)} UDP responder(s).")
        self._update_charts()

    # Redraw the selected device's history and the collected service counts.
    def _update_charts(self) -> None:
        if not hasattr(self, "latency_ax"):
            return
        self.latency_ax.clear()
        self._style_axis(self.latency_ax)
        device = self.devices.get(self.selected_ip or "")
        if device and device.history:
            valid = [(t, value) for t, value in device.history if value is not None]
            if valid:
                self.latency_ax.plot([t for t, _ in valid], [v for _, v in valid],
                                     color=ACCENT, linewidth=2.2, marker="o", markersize=3)
                self.latency_ax.fill_between([t for t, _ in valid], [v for _, v in valid],
                                             color=ACCENT, alpha=0.12)
        self.latency_ax.set_ylabel("Latency (ms)", color=MUTED, fontsize=9)
        self.latency_ax.set_title(device.ip if device else "No device selected", color=TEXT, fontsize=10)
        self.latency_figure.autofmt_xdate()
        self.latency_figure.tight_layout(pad=1.5)
        self.latency_canvas.draw_idle()

        self.protocol_ax.clear()
        self.protocol_ax.set_facecolor(PANEL)
        vals = [self.protocol_totals["TCP"], self.protocol_totals["UDP"]]
        if sum(vals):
            self.protocol_ax.pie(vals, labels=["TCP", "UDP"], colors=[ACCENT, GREEN],
                                 autopct="%1.0f%%", startangle=90,
                                 textprops={"color": TEXT, "fontsize": 10},
                                 wedgeprops={"width": 0.42, "edgecolor": PANEL})
        else:
            self.protocol_ax.text(0.5, 0.5, "No audit results yet", color=MUTED,
                                  ha="center", va="center", transform=self.protocol_ax.transAxes)
        self.protocol_ax.set_title(f"Open services · TCP {vals[0]} / UDP {vals[1]}", color=TEXT, fontsize=10)
        self.protocol_figure.tight_layout(pad=1.5)
        self.protocol_canvas.draw_idle()

    # Report click handler: choose a filename, call reporting.py, show success/fail.
    def export_pdf(self) -> None:
        """Collect report inputs and ask reporting.py to write the PDF."""
        folder_text = self.report_path.get().strip()
        folder = Path(folder_text).expanduser() if folder_text else Path(__file__).resolve().parent
        try:
            output = folder / f"tracen-{datetime.now():%Y%m%d-%H%M%S}.pdf"
            create_pdf_report(output, self.devices, self.events, self.audit_results_by_ip, socket.gethostname())
            self.report_status.configure(text=f"Saved {output}", text_color=GREEN)
            self._log("Report", f"Exported PDF snapshot to {output}.")
        except Exception as exc:
            self.report_status.configure(text=f"Could not create report: {exc}", text_color=RED)
            self._log("Report error", str(exc))

    def email_pdf_report(self) -> None:
        """Create a PDF snapshot and email it to the configured recipient."""
        if not self.save_smtp_settings():
            return

        folder_text = self.report_path.get().strip()
        folder = Path(folder_text).expanduser() if folder_text else Path(__file__).resolve().parent
        output = folder / f"tracen-{datetime.now():%Y%m%d-%H%M%S}.pdf"

        # Copy the session data on the GUI thread so monitoring can continue
        # while the report is built and sent in the background.
        report_data = (
            copy.deepcopy(self.devices),
            list(self.events),
            copy.deepcopy(self.audit_results_by_ip),
            socket.gethostname(),
        )
        smtp_config = dict(self.smtp_config or {})
        self.email_report_button.configure(state="disabled", text="Preparing report…")
        self.report_status.configure(text="Creating PDF and sending email…", text_color=MUTED)
        threading.Thread(
            target=self._email_report_worker,
            args=(output, report_data, smtp_config),
            daemon=True,
        ).start()

    def _email_report_worker(self, output: Path, report_data: tuple, config: dict[str, str]) -> None:
        """Build and send the PDF without blocking the window."""
        try:
            devices, events, audit_results, host = report_data
            create_pdf_report(output, devices, events, audit_results, host)
            message = EmailMessage()
            message["Subject"] = f"{APP_NAME}: network report"
            message["From"] = config["sender"]
            message["To"] = config["recipient"]
            message.set_content(
                f"Attached is the TraceN network report generated on {datetime.now():%Y-%m-%d %H:%M:%S}.\n"
                f"A local copy was saved to: {output}"
            )
            message.add_attachment(
                output.read_bytes(),
                maintype="application",
                subtype="pdf",
                filename=output.name,
            )
            self._deliver_email(config, message)
            result = (True, f"PDF report emailed to {config['recipient']}. Local copy: {output}")
        except Exception as exc:
            result = (False, f"Could not email PDF report: {exc}")
        self.events_queue.put(("email_report", result))


