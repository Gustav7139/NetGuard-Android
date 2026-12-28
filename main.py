from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import csv
import ipaddress
import json
import os
import re
import socket
from threading import Thread
import webbrowser

from kivy.app import App
from kivy.clock import Clock
from kivy.lang import Builder
from kivy.properties import ListProperty, StringProperty
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.scrollview import ScrollView
from kivy.uix.textinput import TextInput
from kivy.utils import platform

KV = r"""
#:import dp kivy.metrics.dp

<NetGuardUI>:
    orientation: "vertical"
    padding: dp(12)
    spacing: dp(8)
    canvas.before:
        Color:
            rgba: .055, .075, .12, 1
        Rectangle:
            pos: self.pos
            size: self.size

    BoxLayout:
        size_hint_y: None
        height: dp(40)
        Label:
            text: "NETGUARD ANDROID"
            font_size: "21sp"
            bold: True
            color: .25, .82, 1, 1
            halign: "left"
            text_size: self.size
            valign: "middle"
        Button:
            text: "Rapport"
            size_hint_x: None
            width: dp(92)
            background_color: .14, .24, .38, 1
            on_release: root.show_security_report()

    Label:
        text: root.status
        size_hint_y: None
        height: dp(36)
        font_size: "13sp"
        color: .85, .92, 1, 1
        text_size: self.width, None
        halign: "left"
        valign: "middle"

    BoxLayout:
        size_hint_y: None
        height: dp(46)
        spacing: dp(6)
        TextInput:
            id: cidr
            text: root.default_cidr
            hint_text: "Réseau CIDR, ex. 192.168.1.0/24"
            multiline: False
            size_hint_x: .68
        Button:
            id: btn_scan
            text: "Scanner"
            bold: True
            background_color: .08, .45, .78, 1
            on_release: root.start_scan(cidr.text)

    BoxLayout:
        size_hint_y: None
        height: dp(40)
        spacing: dp(6)
        TextInput:
            id: search_input
            hint_text: "Filtrer (IP, caméra, port, nom...)"
            multiline: False
            on_text: root.render_devices()
        Button:
            text: "RTSP manuel"
            size_hint_x: None
            width: dp(115)
            background_color: .16, .36, .52, 1
            on_release: root.open_rtsp_popup(None)

    BoxLayout:
        size_hint_y: None
        height: dp(38)
        spacing: dp(6)
        Button:
            text: "Export JSON"
            on_release: root.export_data("json")
        Button:
            text: "Export CSV"
            on_release: root.export_data("csv")

    Label:
        text: "Appareils détectés (appuyez sur une ligne pour agir)"
        size_hint_y: None
        height: dp(24)
        font_size: "13sp"
        bold: True
        color: .75, .85, .98, 1
        text_size: self.width, None
        halign: "left"

    ScrollView:
        do_scroll_x: False
        GridLayout:
            id: results
            cols: 1
            size_hint_y: None
            height: self.minimum_height
            spacing: dp(7)

    Label:
        text: "Supervision Wi-Fi locale • Blocage IP système impossible sans VPNService/root"
        size_hint_y: None
        height: dp(28)
        font_size: "11sp"
        color: .60, .68, .78, 1
        text_size: self.width, None
"""

PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    81: "HTTP-Cam",
    443: "HTTPS",
    445: "SMB",
    554: "RTSP",
    1883: "MQTT",
    3389: "RDP",
    5000: "NAS",
    8000: "HTTP-Cam",
    8080: "HTTP-Alt",
    8123: "HomeAssistant",
    8443: "HTTPS-Alt",
    8554: "RTSP-Alt",
    8899: "ONVIF",
    9100: "Imprimante",
    37777: "NVR/DVR",
}

CAM_PORTS = {554, 8000, 8554, 8899, 37777}
IOT_PORTS = {1883, 8123, 9100}

RISKS = {
    21: "FTP non chiffré : préférer SFTP",
    23: "Telnet non chiffré : à désactiver",
    80: "Interface HTTP sans chiffrement : vérifier le mot de passe",
    445: "Partage SMB exposé : vérifier les autorisations",
    554: "Flux RTSP : exiger un mot de passe fort",
    1883: "MQTT : activer l'authentification",
    3389: "Bureau à distance exposé sur le réseau local",
    8899: "ONVIF : changer les identifiants par défaut",
    37777: "Enregistreur NVR/DVR : vérifier les mises à jour",
}


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))
        return s.getsockname()[0]
    except Exception:
        return "192.168.1.2"
    finally:
        s.close()


def ssdp_discover(timeout=1.1):
    found = {}
    pkt = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b'MAN: "ssdp:discover"\r\n'
        b"MX: 1\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, ("239.255.255.250", 1900))
        while True:
            data, addr = s.recvfrom(2048)
            ip = addr[0]
            txt = data.decode("utf-8", errors="ignore")
            srv = re.search(r"^SERVER:\s*(.+)$", txt, re.I | re.M)
            if srv and ip not in found:
                found[ip] = srv.group(1).strip()[:80]
    except Exception:
        pass
    finally:
        s.close()
    return found


def probe_http_title(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.35)
    try:
        s.connect((ip, port))
        s.sendall(b"GET / HTTP/1.0\r\nHost: local\r\n\r\n")
        raw = s.recv(1024).decode("latin-1", errors="ignore")
        title = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
        srv = re.search(r"^Server:\s*(.+)$", raw, re.I | re.M)
        parts = []
        if srv:
            parts.append(srv.group(1).strip())
        if title:
            parts.append(re.sub(r"\s+", " ", title.group(1)).strip())
        return " | ".join(parts)[:80]
    except Exception:
        return ""
    finally:
        s.close()


def probe(ip_obj, ssdp_map):
    ip = str(ip_obj)
    opened = []
    for port in PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.20)
        try:
            if s.connect_ex((ip, port)) == 0:
                opened.append(port)
        except OSError:
            pass
        finally:
            s.close()

    hint = ssdp_map.get(ip, "")
    if not opened and not hint:
        return None

    try:
        host = socket.gethostbyaddr(ip)[0]
    except Exception:
        host = "Hôte inconnu"

    if not hint:
        for hp in (80, 8000, 8080, 8123):
            if hp in opened:
                hint = probe_http_title(ip, hp)
                if hint:
                    break

    blob = f"{host} {hint}".lower()
    if any(p in CAM_PORTS for p in opened) or any(k in blob for k in ("cam", "rtsp", "onvif", "nvr", "dvr", "hikvision", "dahua", "reolink", "tapo")):
        role = "Caméra / NVR"
    elif ip.endswith(".1") or ip.endswith(".254"):
        role = "Box / Routeur"
    elif any(p in (445, 3389, 22) for p in opened):
        role = "Poste / Serveur"
    elif any(p in IOT_PORTS for p in opened):
        role = "IoT / Objet connecté"
    elif 80 in opened or 443 in opened or 8080 in opened:
        role = "Interface web"
    else:
        role = "Appareil réseau"

    return {
        "ip": ip,
        "hostname": host,
        "type_probable": role,
        "ports_ouverts": opened,
        "indice": hint,
    }


def open_android_uri(uri):
    if platform == "android":
        try:
            from jnius import autoclass

            PythonActivity = autoclass("org.kivy.android.PythonActivity")
            Intent = autoclass("android.content.Intent")
            Uri = autoclass("android.net.Uri")
            intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri))
            PythonActivity.mActivity.startActivity(intent)
            return True, "Ouverture via Android..."
        except Exception as exc:
            return False, f"Aucun lecteur compatible trouvé : {exc}"
    webbrowser.open(uri)
    return True, "Ouverture dans le navigateur..."


class NetGuardUI(BoxLayout):
    status = StringProperty("Prêt. Connectez-vous au Wi-Fi du réseau à analyser.")
    default_cidr = StringProperty("")
    devices = ListProperty([])

    def __init__(self, **kw):
        super().__init__(**kw)
        self.scanning = False
        ip = local_ip()
        parts = ip.split(".")
        self.default_cidr = ".".join(parts[:3]) + ".0/24"
        self.status = f"IP locale : {ip} • Prêt à scanner"
        self.store_path = os.path.join(App.get_running_app().user_data_dir, "netguard_inventory.json")
        self.inventory = self._load_inventory()

    def _load_inventory(self):
        try:
            with open(self.store_path, encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_inventory(self):
        try:
            with open(self.store_path, "w", encoding="utf-8") as f:
                json.dump(self.inventory, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def start_scan(self, cidr):
        if self.scanning:
            return
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
            if net.version != 4 or net.num_addresses > 256:
                raise ValueError("Limitez le scan à un réseau IPv4 /24 (256 adresses max).")
        except Exception as e:
            self.status = f"Réseau invalide : {e}"
            return

        self.scanning = True
        self.ids.btn_scan.disabled = True
        self.status = f"Analyse de {net} en cours..."
        self.ids.results.clear_widgets()
        Thread(target=self._scan_worker, args=(net,), daemon=True).start()

    def _scan_worker(self, net):
        ssdp_map = ssdp_discover()
        found = []
        addresses = list(net.hosts())
        with ThreadPoolExecutor(max_workers=40) as pool:
            jobs = [pool.submit(probe, ip, ssdp_map) for ip in addresses]
            for job in as_completed(jobs):
                try:
                    d = job.result()
                    if d:
                        found.append(d)
                except Exception:
                    pass
        found.sort(key=lambda d: ipaddress.ip_address(d["ip"]))
        Clock.schedule_once(lambda dt: self._show_results(found), 0)

    def _show_results(self, found):
        now = datetime.now().strftime("%d/%m/%Y %H:%M")
        first_run = not bool(self.inventory)
        new_count = 0

        for d in found:
            ip = d["ip"]
            old = self.inventory.get(ip)
            rec = self.inventory.setdefault(
                ip,
                {"first": now, "name": "", "trusted": first_run, "rtsp_url": ""},
            )
            d["nouveau"] = old is None and not first_run
            if d["nouveau"]:
                new_count += 1
            rec["last"] = now
            d["nom_perso"] = rec.get("name", "")
            d["trusted"] = rec.get("trusted", False)
            d["rtsp_url"] = rec.get("rtsp_url", "")

        self._save_inventory()
        self.devices = found
        self.scanning = False
        self.ids.btn_scan.disabled = False
        cams = sum(1 for d in found if d["type_probable"] == "Caméra / NVR")
        self.status = f"Terminé : {len(found)} appareil(s) • {cams} caméra(s) • {new_count} nouveau(x)"
        self.render_devices()

    def render_devices(self):
        container = self.ids.results
        container.clear_widgets()
        query = self.ids.search_input.text.strip().lower() if "search_input" in self.ids else ""

        for d in self.devices:
            ports_txt = ", ".join(f"{p}({PORTS.get(p, '')})" for p in d["ports_ouverts"]) or "SSDP uniquement"
            blob = f"{d['ip']} {d['type_probable']} {d['hostname']} {d.get('nom_perso', '')} {ports_txt} {d.get('indice', '')}".lower()
            if query and query not in blob:
                continue

            badge = " [NOUVEAU]" if d.get("nouveau") else (" [CONFIANCE]" if d.get("trusted") else "")
            nom = f" ({d['nom_perso']})" if d.get("nom_perso") else ""
            hint_line = f"\nIndice : {d['indice']}" if d.get("indice") else ""
            text = (
                f"[b]{d['ip']}{nom}[/b]  •  {d['type_probable']}{badge}\n"
                f"{d['hostname']}  |  Ports : {ports_txt}{hint_line}"
            )
            btn = Button(
                text=text,
                markup=True,
                size_hint_y=None,
                height=115 if hint_line else 96,
                halign="left",
                valign="middle",
                background_color=(0.11, 0.16, 0.25, 1) if not d.get("nouveau") else (0.28, 0.22, 0.08, 1),
                color=(0.94, 0.96, 1, 1),
            )
            btn.bind(size=lambda obj, val: setattr(obj, "text_size", (val[0] - 20, None)))
            btn.bind(on_release=lambda _b, dev=d: self.open_device_actions(dev))
            container.add_widget(btn)

    def open_device_actions(self, d):
        ip = d["ip"]
        rec = self.inventory.setdefault(ip, {"first": "", "last": "", "name": "", "trusted": False, "rtsp_url": ""})
        tips = [RISKS[p] for p in d["ports_ouverts"] if p in RISKS]
        if not rec.get("trusted"):
            tips.insert(0, "Appareil non marqué de confiance")

        box = BoxLayout(orientation="vertical", padding=10, spacing=8)
        info = (
            f"IP : {ip}\n"
            f"Rôle : {d['type_probable']}\n"
            f"Hôte : {d['hostname']}\n"
            f"Ports : {', '.join(map(str, d['ports_ouverts'])) or 'Aucun'}\n"
            f"Confiance : {'OUI' if rec.get('trusted') else 'NON'}\n"
            f"Alertes : {' ; '.join(tips) or 'RAS'}"
        )
        lbl = Label(text=info, halign="left", valign="top", size_hint_y=None, height=165)
        lbl.bind(size=lambda obj, val: setattr(obj, "text_size", (val[0], None)))
        box.add_widget(lbl)

        name_in = TextInput(text=rec.get("name", ""), hint_text="Nom personnalisé (ex. Caméra Jardin)", multiline=False, size_hint_y=None, height=44)
        box.add_widget(name_in)

        popup = Popup(title=f"Appareil {ip}", content=box, size_hint=(0.92, 0.78))

        def save_name(_btn):
            rec["name"] = d["nom_perso"] = name_in.text.strip()
            self._save_inventory()
            self.render_devices()
            popup.dismiss()

        def toggle_trust(_btn):
            rec["trusted"] = d["trusted"] = not rec.get("trusted", False)
            d["nouveau"] = False
            self._save_inventory()
            self.render_devices()
            popup.dismiss()

        def open_web(_btn):
            port = 8000 if 8000 in d["ports_ouverts"] else (8080 if 8080 in d["ports_ouverts"] else 80)
            ok, msg = open_android_uri(f"http://{ip}:{port}")
            self.status = msg
            popup.dismiss()

        def open_rtsp(_btn):
            popup.dismiss()
            self.open_rtsp_popup(d)

        b_save = Button(text="Enregistrer le nom", size_hint_y=None, height=44, background_color=(0.08, 0.45, 0.78, 1))
        b_save.bind(on_release=save_name)
        b_rtsp = Button(text="Ouvrir flux RTSP (VLC / lecteur)", size_hint_y=None, height=44, background_color=(0.14, 0.48, 0.36, 1))
        b_rtsp.bind(on_release=open_rtsp)
        b_web = Button(text="Ouvrir interface Web (HTTP)", size_hint_y=None, height=44)
        b_web.bind(on_release=open_web)
        b_trust = Button(text="Basculer Confiance", size_hint_y=None, height=44)
        b_trust.bind(on_release=toggle_trust)
        b_close = Button(text="Fermer", size_hint_y=None, height=42)
        b_close.bind(on_release=popup.dismiss)

        for w in (b_save, b_rtsp, b_web, b_trust, b_close):
            box.add_widget(w)
        popup.open()

    def open_rtsp_popup(self, d):
        ip = d["ip"] if d else "192.168.1.50"
        rec = self.inventory.get(ip, {}) if d else {}
        default_url = rec.get("rtsp_url") or f"rtsp://admin:MotDePasseFort@{ip}:554/h264Preview_01_main"

        box = BoxLayout(orientation="vertical", padding=10, spacing=8)
        help_lbl = Label(
            text="Saisissez l'URL RTSP complète. Android ouvrira le flux dans VLC ou votre lecteur vidéo compatible RTSP.",
            size_hint_y=None,
            height=64,
            halign="left",
            valign="middle",
        )
        help_lbl.bind(size=lambda obj, val: setattr(obj, "text_size", (val[0], None)))
        url_in = TextInput(text=default_url, multiline=False, size_hint_y=None, height=46)
        box.add_widget(help_lbl)
        box.add_widget(url_in)

        popup = Popup(title="Visionneur RTSP Android", content=box, size_hint=(0.94, 0.48))

        def launch_rtsp(_btn):
            url = url_in.text.strip()
            if not url.lower().startswith(("rtsp://", "rtsps://")):
                self.status = "URL invalide : doit commencer par rtsp://"
                return
            if d:
                r = self.inventory.setdefault(ip, {"first": "", "last": "", "name": "", "trusted": False, "rtsp_url": ""})
                r["rtsp_url"] = d["rtsp_url"] = url
                self._save_inventory()
            ok, msg = open_android_uri(url)
            self.status = msg
            popup.dismiss()

        b_go = Button(text="Lancer le flux RTSP", size_hint_y=None, height=46, background_color=(0.08, 0.45, 0.78, 1))
        b_go.bind(on_release=launch_rtsp)
        b_cancel = Button(text="Annuler", size_hint_y=None, height=42)
        b_cancel.bind(on_release=popup.dismiss)
        box.add_widget(b_go)
        box.add_widget(b_cancel)
        popup.open()

    def show_security_report(self):
        lines = []
        for d in self.devices:
            tips = [RISKS[p] for p in d["ports_ouverts"] if p in RISKS]
            if not d.get("trusted"):
                tips.insert(0, "Non marqué de confiance")
            lines.append(f"• {d['ip']} ({d.get('nom_perso') or d['type_probable']}) : {' ; '.join(tips) or 'RAS'}")
        report_txt = "\n\n".join(lines) if lines else "Lancez d'abord un scan réseau."

        box = BoxLayout(orientation="vertical", padding=10, spacing=8)
        sv = ScrollView()
        lbl = Label(text=report_txt, size_hint_y=None, halign="left", valign="top")
        lbl.bind(size=lambda obj, val: setattr(obj, "text_size", (val[0], None)))
        lbl.bind(texture_size=lambda obj, val: setattr(obj, "height", val[1] + 20))
        sv.add_widget(lbl)
        box.add_widget(sv)
        popup = Popup(title="Rapport de sécurité réseau", content=box, size_hint=(0.94, 0.78))
        b_close = Button(text="Fermer", size_hint_y=None, height=44)
        b_close.bind(on_release=popup.dismiss)
        box.add_widget(b_close)
        popup.open()

    def export_data(self, fmt):
        try:
            folder = App.get_running_app().user_data_dir
            path = os.path.join(folder, f"netguard_devices.{fmt}")
            with open(path, "w", newline="", encoding="utf-8") as f:
                if fmt == "json":
                    json.dump(self.devices, f, ensure_ascii=False, indent=2)
                else:
                    fields = ["ip", "nom_perso", "hostname", "type_probable", "ports_ouverts", "indice", "trusted"]
                    writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(self.devices)
            self.status = f"Export enregistré : {path}"
        except Exception as e:
            self.status = f"Erreur export : {e}"


class NetGuardApp(App):
    def build(self):
        Builder.load_string(KV)
        return NetGuardUI()


if __name__ == "__main__":
    NetGuardApp().run()
