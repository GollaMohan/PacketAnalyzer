from scapy.all import sniff, IP, TCP, UDP, ARP, get_if_list
import time
import threading

# Global storage
packet_list = []
connection_data = {}
stop_sniffing = threading.Event()

def packet_callback(pkt):
    global packet_list

    if IP in pkt:
        timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(pkt.time))
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        protocol = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "UNKNOWN"
        src_port = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport if UDP in pkt else 0
        dst_port = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport if UDP in pkt else 0
        length = len(pkt)
        conn_state = "ESTABLISHED" if protocol in ["TCP", "UDP"] else "UNKNOWN"
        history = "S" if TCP in pkt and pkt[TCP].flags == "S" else "."

        connection_key = (src_ip, dst_ip, src_port, dst_port, protocol)

        if connection_key not in connection_data:
            connection_data[connection_key] = [pkt.time, 0, 1, 0]  # start_time, bytes, orig_pkts, resp_pkts
        else:
            connection_data[connection_key][1] += length
            if (pkt[IP].src, pkt[IP].dst) == (src_ip, dst_ip):
                connection_data[connection_key][2] += 1
            else:
                connection_data[connection_key][3] += 1

        duration = pkt.time - connection_data[connection_key][0]
        data = {
            "Time": timestamp,
            "Duration": round(duration, 3),
            "id.orig_h": src_ip,
            "id.resp_h": dst_ip,
            "id.orig_p": src_port,
            "id.resp_p": dst_port,
            "proto": protocol,
            "orig_bytes": connection_data[connection_key][1],
            "resp_bytes": length,
            "conn_state": conn_state,
            "history": history,
            "orig_pkts": connection_data[connection_key][2],
            "resp_pkts": connection_data[connection_key][3],
            "label": "Unclassified"
        }
        packet_list.append(data)

    if stop_sniffing.is_set():
        return True

def get_default_interface():
    interfaces = get_if_list()
    for iface in interfaces:
        if "en0" in iface:  # en0 is the default Wi-Fi interface on macOS
            return iface
        elif "en" in iface:  # enX interfaces are Ethernet interfaces
            return iface
    return interfaces[0] if interfaces else None

def start_capture(iface=None):
    if iface is None:
        iface = "en0" # Use the function to get the default interface
    
    print(f"Starting Packet Capture on {iface}...")
    sniff(prn=packet_callback, store=False, iface=iface, stop_filter=lambda p: stop_sniffing.is_set())

def start_capture_thread(iface=None):
    global stop_sniffing
    stop_sniffing.clear()
    capture_thread = threading.Thread(target=start_capture, args=(iface,), daemon=True)
    capture_thread.start()
    return capture_thread

def stop_capture():
    global stop_sniffing
    stop_sniffing.set()
    print("Packet capture stopped.")

def list_interfaces():
    interfaces = get_if_list()
    print("Available Interfaces:")
    for i, iface in enumerate(interfaces):
        print(f"{i + 1}. {iface}")
