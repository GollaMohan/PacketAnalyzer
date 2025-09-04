#!/usr/bin/env python3

import tkinter as tk
from tkinter import ttk
from packet_capture import packet_list, start_capture_thread, stop_capture
import classification
from visualization import show_graph
from stats import update_stats
from export import save_to_csv
from filtering import add_filter_widgets

# Track last index to process only new packets
last_index = 0

# -----------------------------
# Table Update Function
# -----------------------------
def update_table(packet_list, stats_label):
    """Updates the Treeview table and statistics every 2 seconds."""
    global last_index

    for pkt in packet_list[last_index:]:
        label = classification.classify_packet(pkt)
        pkt["label"] = label

        row = (
            pkt.get("Time"), pkt.get("Duration"), pkt.get("id.orig_h"), pkt.get("id.resp_h"),
            pkt.get("id.orig_p"), pkt.get("id.resp_p"), pkt.get("proto"),
            pkt.get("orig_bytes"), pkt.get("resp_bytes"), pkt.get("conn_state"),
            pkt.get("history"), pkt.get("orig_pkts"), pkt.get("resp_pkts"), label
        )
        tree.insert("", "end", values=row)

    last_index = len(packet_list)
    update_stats(packet_list, stats_label)

    root.after(2000, lambda: update_table(packet_list, stats_label))


# Start & stop packet sniffing
def start_sniffing():
    start_capture_thread()

def stop_sniffing():
    stop_capture()


# -----------------------------
# GUI Initialization
# -----------------------------
root = tk.Tk()
root.title("Real-Time Packet Analyzer")
root.geometry("1200x600")

# Treeview for packet table
columns = [
    "Time", "Duration", "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p",
    "proto", "orig_bytes", "resp_bytes", "conn_state", "history",
    "orig_pkts", "resp_pkts", "label"
]

tree = ttk.Treeview(root, columns=columns, show="headings")
for col in columns:
    tree.heading(col, text=col, anchor="center")
    tree.column(col, width=90, anchor="center")
tree.pack(expand=True, fill="both", padx=10, pady=10)

# Stats label
stats_label = tk.Label(root, text="Total: 0 | TCP: 0 | UDP: 0 | Malicious: 0")
stats_label.pack(fill="x", pady=5)

# Buttons
btn_frame = tk.Frame(root)
btn_frame.pack(pady=10)

tk.Button(btn_frame, text="Start Sniffing", command=start_sniffing).grid(row=0, column=0, padx=10)
tk.Button(btn_frame, text="Stop Sniffing", command=stop_sniffing).grid(row=0, column=1, padx=10)
tk.Button(btn_frame, text="Show Graph", command=lambda: show_graph(packet_list)).grid(row=0, column=2, padx=10)
tk.Button(btn_frame, text="Export to CSV", command=lambda: save_to_csv(packet_list), bg="lightblue").grid(row=0, column=3, padx=10)
tk.Button(btn_frame, text="Quit", command=root.destroy, bg="lightcoral").grid(row=0, column=4, padx=10)

# Filters / Search / Dark Mode
add_filter_widgets(root, tree, packet_list, stats_label, btn_frame)

# Start table updates
root.after(2000, lambda: update_table(packet_list, stats_label))
root.mainloop()
