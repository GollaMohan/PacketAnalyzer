from tkinter import messagebox
import time   # ✅ For cooldown timing

# ✅ Global cooldown control
last_alert_time = 0  
ALERT_COOLDOWN = 20  # seconds

def update_stats(packet_list, stats_label):
    """Updates the statistics label in the GUI."""
    global last_alert_time   # track last shown alert time

    tcp = sum(1 for pkt in packet_list if pkt["proto"] == "TCP")
    udp = sum(1 for pkt in packet_list if pkt["proto"] == "UDP")
    total = len(packet_list)
    malicious = sum(1 for pkt in packet_list if pkt.get("label") == "Malicious")

    # Update GUI label text
    stats_label.config(
        text=f"Total: {total} | TCP: {tcp} | UDP: {udp} | Malicious: {malicious}"
    )

    # ✅ Only show alert if malicious packets exist and cooldown passed
    if malicious > 0 and (time.time() - last_alert_time > ALERT_COOLDOWN):
        messagebox.showwarning("⚠️ Alert", f"⚠️ {malicious} Malicious Packets Detected!")
        last_alert_time = time.time()   # update timestamp
