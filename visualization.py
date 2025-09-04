import matplotlib.pyplot as plt
import pandas as pd
from tkinter import messagebox

def show_graph(packet_list):
    """Displays a bar chart of protocol distribution."""
    if not packet_list:
        messagebox.showwarning("No Data", "No packets captured yet!")
        return

    protocols = [pkt["proto"] for pkt in packet_list]
    counts = pd.Series(protocols).value_counts()

    plt.figure(figsize=(6, 4))
    counts.plot(kind="bar", color=["blue", "green", "red"])
    plt.title("Packet Protocol Distribution")
    plt.xlabel("Protocol")
    plt.ylabel("Count")
    plt.tight_layout()
    plt.show()
