import tkinter as tk
from tkinter import ttk

# -----------------------------
# Global States
# -----------------------------
current_filter = "All"
search_query = ""


def apply_filter(tree, packet_list, filter_var, search_var):
    """Rebuild table based on filter + search."""
    global current_filter, search_query
    current_filter = filter_var.get()
    search_query = search_var.get()

    tree.delete(*tree.get_children())  # clear table

    for pkt in packet_list:
        label = pkt.get("label", "Unknown")

        # Filter logic
        if current_filter == "Benign" and label != "Benign":
            continue
        if current_filter == "Malicious" and label != "Malicious":
            continue

        # Search logic (case-insensitive in any field)
        if search_query:
            if not any(search_query.lower() in str(value).lower() for value in pkt.values()):
                continue

        row = (
            pkt.get("Time"), pkt.get("Duration"), pkt.get("id.orig_h"), pkt.get("id.resp_h"),
            pkt.get("id.orig_p"), pkt.get("id.resp_p"), pkt.get("proto"),
            pkt.get("orig_bytes"), pkt.get("resp_bytes"), pkt.get("conn_state"),
            pkt.get("history"), pkt.get("orig_pkts"), pkt.get("resp_pkts"), label
        )
        tree.insert("", "end", values=row)


def add_filter_widgets(root, tree, packet_list, stats_label, btn_frame):
    """Attach filter/search controls to the GUI, centered."""
    filter_var = tk.StringVar(value="All")
    search_var = tk.StringVar()

    # Create a frame to hold filter/search
    control_frame = tk.Frame(root)
    control_frame.pack(pady=10, fill="x")  # full width for centering

    # Inner frame to center widgets horizontally
    inner_frame = tk.Frame(control_frame)
    inner_frame.pack(anchor="center")

    # Filter dropdown
    tk.Label(inner_frame, text="Filter:").pack(side="left", padx=5)
    filter_dropdown = ttk.Combobox(inner_frame, textvariable=filter_var,
                                   values=["All", "Benign", "Malicious"], width=12)
    filter_dropdown.pack(side="left", padx=5)
    filter_dropdown.bind("<<ComboboxSelected>>",
                         lambda e: apply_filter(tree, packet_list, filter_var, search_var))

    # Search box
    tk.Label(inner_frame, text="Search:").pack(side="left", padx=5)
    search_entry = ttk.Entry(inner_frame, textvariable=search_var, width=20)
    search_entry.pack(side="left", padx=5)
    search_entry.bind("<KeyRelease>", lambda e: apply_filter(tree, packet_list, filter_var, search_var))
