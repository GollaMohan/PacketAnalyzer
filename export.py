import pandas as pd
from tkinter import messagebox, filedialog

def save_to_csv(packet_list):
    """Exports packets to CSV using a file dialog."""
    if not packet_list:
        messagebox.showwarning("No Data", "No packets captured to export!")
        return

    file_path = filedialog.asksaveasfilename(defaultextension=".csv",
                                             filetypes=[("CSV files", "*.csv")],
                                             title="Save CSV File")
    if file_path:
        df = pd.DataFrame(packet_list)
        # Only use existing labels
        df["Malware Label"] = [pkt.get("label", "Unknown") for pkt in packet_list]
        df.to_csv(file_path, index=False)
        messagebox.showinfo("Export Successful", f"Packets saved to:\n{file_path}")
