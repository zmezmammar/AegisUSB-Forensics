import os
import sys
import psutil
import socket
import uuid
import struct
import subprocess
from datetime import datetime, timedelta
import customtkinter as ctk
from tkinter import messagebox

try:
    import winreg
    IS_WINDOWS = True
except ImportError:
    IS_WINDOWS = False

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class CrossPlatformForensicApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("Cross-Platform Enterprise Forensic & Network Scanner v5.0")
        self.geometry("1200x820")
        
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)
        
        # ------------------ TOP PANEL ARCHITECTURE ------------------
        self.control_panel = ctk.CTkFrame(self, height=90, corner_radius=8, fg_color="#1E1E1E")
        self.control_panel.grid(row=0, column=0, sticky="ew", padx=15, pady=10)
        
        self.btn_auto_run = ctk.CTkButton(
            self.control_panel, 
            text="START FULL AUTOMATED FORENSICS", 
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#2E7D32", hover_color="#1B5E20", height=45,
            command=self.execute_full_automation
        )
        self.btn_auto_run.grid(row=0, column=0, padx=10, pady=20, sticky="w")
        
        self.btn_clean = ctk.CTkButton(
            self.control_panel, text="PURGE & CLEAN THREATS",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#555555", hover_color="#B71C1C", height=45,
            state="disabled", command=self.execute_manual_cleanup
        )
        self.btn_clean.grid(row=0, column=1, padx=5, pady=20, sticky="w")
        
        self.btn_export = ctk.CTkButton(
            self.control_panel, text="EXPORT REPORT FILE",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#1976D2", hover_color="#0D47A1", height=45,
            state="disabled", command=self.export_report_file
        )
        self.btn_export.grid(row=0, column=2, padx=5, pady=20, sticky="w")

        self.btn_copy = ctk.CTkButton(
            self.control_panel, text="COPY REPORT TO CLIPBOARD",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#424242", hover_color="#616161", height=45,
            state="disabled", command=self.copy_to_clipboard
        )
        self.btn_copy.grid(row=0, column=3, padx=5, pady=20, sticky="w")
        
        self.status_label = ctk.CTkLabel(
            self.control_panel, text="Status: System Idle", 
            font=ctk.CTkFont(size=12, weight="bold"), text_color="#FFB300"
        )
        self.status_label.grid(row=0, column=4, padx=15, pady=20, sticky="e")
        
        # ------------------ SCANNABLE CONSOLE DISPLAY ------------------
        self.console = ctk.CTkTextbox(self, font=ctk.CTkFont(family="Consolas", size=12))
        self.console.grid(row=1, column=0, padx=15, pady=15, sticky="nsew")
        
        # ------------------ FOOTER (SIGNATURE BRANDING) ------------------
        self.footer = ctk.CTkFrame(self, height=25, fg_color="transparent")
        self.footer.grid(row=2, column=0, sticky="ew", padx=15, pady=2)
        self.signature_label = ctk.CTkLabel(
            self.footer, text="[ Developed by Eng. Ammar Zmezm ]", 
            font=ctk.CTkFont(family="Consolas", size=10, weight="bold"), text_color="#555555"
        )
        self.signature_label.pack(side="right", padx=10)
        
        self.report_data = []
        self.suspicious_files = []
        self.suspicious_processes = []

    def log(self, text):
        self.console.insert("end", text + "\n")
        self.report_data.append(text)
        self.console.see("end")
        
    def clear_console(self):
        self.console.delete("1.0", "end")
        self.report_data = []
        self.suspicious_files = []
        self.suspicious_processes = []
        self.btn_clean.configure(state="disabled", text="PURGE & CLEAN THREATS", fg_color="#555555")
        self.btn_export.configure(state="disabled")
        self.btn_copy.configure(state="disabled")

    def convert_filetime(self, low, high):
        try:
            if low == 0 and high == 0: return "Unknown"
            filetime = (high << 32) + low
            return datetime(1601, 1, 1) + timedelta(microseconds=filetime // 10)
        except Exception: return "Parsing Error"

    def execute_full_automation(self):
        self.clear_console()
        self.status_label.configure(text="Status: AUDITING...", text_color="#1E88E5")
        self.update_idletasks()
        
        current_os = "WINDOWS" if IS_WINDOWS else "LINUX/UNIX"
        self.log("="*115)
        self.log(f"ADVANCED CYBER FORENSICS REPORT | OS DETECTED: {current_os} | TIMESTAMP: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log("="*115)
        
        current_script_path = os.path.abspath(__file__)
        desktop_dir = os.path.join(os.path.expanduser('~'), 'Desktop')
        target_report_path = os.path.abspath(os.path.join(desktop_dir, 'forensic_report.txt'))
        
        try:
            hostname = socket.gethostname()
            ip_address = socket.gethostbyname(hostname)
            mac_raw = uuid.getnode()
            mac_address = ':'.join(['{:02x}'.format((mac_raw >> ele) & 0xff) for ele in range(0,8*6,8)][::-1]).upper()
            
            self.log(f"[+] Endpoint Hostname : {hostname}")
            self.log(f"[+] Local IPv4 Address : {ip_address}")
            self.log(f"[+] Local MAC Address  : {mac_address}")
            self.log("\n[*] Discovering Live Internal Network Neighbors:")
            self.log(f"{'Network Host IP':<25} | {'Physical MAC Address':<25}")
            self.log("-" * 60)
            
            arp_cmd = "arp -a" if IS_WINDOWS else "arp -an"
            arp_output = subprocess.check_output(arp_cmd, shell=True).decode('utf-8', errors='ignore')
            for line in arp_output.splitlines():
                if IS_WINDOWS:
                    if "dynamic" in line or "static" in line:
                        parts = line.split()
                        if len(parts) >= 2: self.log(f"{parts[0]:<25} | {parts[1].upper():<25}")
                else:
                    if "?" in line or "(" in line:
                        parts = line.replace("(", "").replace(")", "").split()
                        if len(parts) >= 4: self.log(f"{parts[1]:<25} | {parts[3].upper():<25}")
        except Exception as e:
            self.log(f"[-] Network profiling error: {str(e)}")

        self.log("\n[STAGE 2] HARDWARE LOGS: HISTORICAL MARKS...")
        if IS_WINDOWS:
            usb_key_path = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
            try:
                reg_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, usb_key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                self.log(f"{'Hardware Device ID Descriptor':<55} | {'First Insertion Time (UTC)'}")
                self.log("-" * 115)
                i = 0
                while True:
                    try:
                        device_class = winreg.EnumKey(reg_key, i)
                        device_key = winreg.OpenKey(reg_key, device_class, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                        j = 0
                        while True:
                            try:
                                serial = winreg.EnumKey(device_key, j)
                                prop_path = usb_key_path + "\\" + device_class + "\\" + serial + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0064"
                                timestamp_str = "Timestamp Unresolved"
                                try:
                                    prop_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, prop_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                                    value, _ = winreg.QueryValueEx(prop_key, "")
                                    if len(value) >= 8:
                                        low, high = struct.unpack("<II", value[:8])
                                        timestamp_str = str(self.convert_filetime(low, high))
                                    prop_key.Close()
                                except OSError: pass
                                self.log(f"{device_class:<55} | {timestamp_str}")
                                j += 1
                            except OSError: break
                        device_key.Close()
                        i += 1
                    except OSError: break
                reg_key.Close()
            except Exception: pass
        else:
            try:
                lsusb_output = subprocess.check_output("lsusb", shell=True).decode('utf-8', errors='ignore')
                for line in lsusb_output.splitlines(): self.log(f"[+] Connected Hardware Block: {line}")
            except Exception: pass

        self.log("\n[STAGE 3] MONITORING VOLATILE LIVING-OFF-THE-LAND INJECTIONS...")
        target_shells = ["powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "bash", "sh", "zsh"]
        current_pid = os.getpid()
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                if proc.info['name'].lower() in target_shells and proc.info['pid'] != current_pid:
                    self.suspicious_processes.append(proc.info)
                    self.log(f"[ALERT FOUND] Suspicious Shell Context Active: PID {proc.info['pid']} ({proc.info['name']})")
            except (psutil.NoSuchProcess, psutil.AccessDenied): continue

        self.log("\n[STAGE 4] AUDITING RECENT CONTEXT MUTATIONS (PAST 24 HOURS)...")
        scan_targets = [os.environ.get('TEMP'), desktop_dir] if IS_WINDOWS else ['/tmp', desktop_dir]
        time_threshold = datetime.now() - timedelta(hours=24)
        for path in scan_targets:
            if not path or not os.path.exists(path): continue
            self.log(f"[*] Scanning Directory Hive: {path}")
            for root, _, files in os.walk(path):
                for file in files:
                    file_path = os.path.join(root, file)
                    abs_file_path = os.path.abspath(file_path)
                    if abs_file_path == current_script_path or abs_file_path == target_report_path: continue
                    try:
                        created_time = datetime.fromtimestamp(os.path.getctime(file_path))
                        if created_time > time_threshold:
                            file_size_kb = os.path.getsize(file_path) / 1024
                            self.suspicious_files.append(file_path)
                            self.log(f"[ALERT FOUND] File Mutation: {file} | Size: {file_size_kb:.2f} KB | Path: {file_path}")
                    except Exception: continue

        total_threats = len(self.suspicious_files) + len(self.suspicious_processes)
        self.log("\n" + "="*115)
        self.log(f"[AUDIT DONE] Scan completed. Found [{len(self.suspicious_processes)}] active shells & [{len(self.suspicious_files)}] dropped files.")
        self.log("="*115)
        
        self.btn_export.configure(state="normal")
        self.btn_copy.configure(state="normal")
        
        if total_threats > 0:
            self.status_label.configure(text=f"Status: {total_threats} THREATS PENDING CLEAN", text_color="#F44336")
            self.btn_clean.configure(state="normal", text=f"PURGE & CLEAN [{total_threats}] DETECTED THREATS", fg_color="#D32F2F")
            messagebox.showwarning("Threat Detection", f"Analysis complete!\nDetected {total_threats} items pending execution.")
        else:
            self.status_label.configure(text="Status: System Clear.", text_color="#4CAF50")
            self.btn_clean.configure(text="SYSTEM SECURE", state="disabled", fg_color="#444444")

    def execute_manual_cleanup(self):
        confirmation = messagebox.askyesno("Confirm Remediation Action", "Are you sure you want to kill tracked process structures and purge dropped payloads?")
        if not confirmation: return
        self.log("\n" + "#"*50); self.log("[*] STARTING AUTHORIZED REMEDIATION PURGE..."); self.log("#"*50)
        for proc in self.suspicious_processes:
            try: psutil.Process(proc['pid']).terminate()
            except Exception: pass
        for file_path in self.suspicious_files:
            try:
                if os.path.exists(file_path): os.remove(file_path)
            except Exception: pass
        self.log("\n[+] Remediation complete. System execution space stabilized.")
        self.status_label.configure(text="Status: Cleanup Finished.", text_color="#4CAF50")
        self.btn_clean.configure(text="CLEANUP SUCCESSFUL", state="disabled", fg_color="#2E7D32")

    def export_report_file(self):
        try:
            desktop_dir = os.path.join(os.path.expanduser('~'), 'Desktop')
            target_path = os.path.join(desktop_dir, 'forensic_report.txt')
            with open(target_path, "w", encoding="utf-8") as report: report.write("\n".join(self.report_data))
            messagebox.showinfo("Report Exported", f"Forensic ledger saved successfully at:\n{target_path}")
        except Exception as e: messagebox.showerror("Export Failed", f"Could not write forensic ledger: {str(e)}")

    def copy_to_clipboard(self):
        try:
            self.clipboard_clear(); full_text = self.console.get("1.0", "end-1c")
            self.clipboard_append(full_text); self.update()
            messagebox.showinfo("Clipboard Success", "Full report copied to clipboard successfully!")
        except Exception: pass

if __name__ == "__main__":
    app = CrossPlatformForensicApp()
    app.mainloop()