from scapy.all import sniff, IP, TCP, UDP, ICMP
import tkinter as tk
from tkinter import messagebox
from threading import Thread
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import csv
from datetime import datetime

# ---------------- DATA STORAGE ----------------
stats = {"TCP": 0, "UDP": 0, "ICMP": 0}
captured_data = []  # List to store packet details for CSV export
running = False

# ---------------- LOGIC ----------------

def process_packet(packet):
    global running
    if not running or IP not in packet: 
        return

    proto = None
    if TCP in packet: proto = "TCP"
    elif UDP in packet: proto = "UDP"
    elif ICMP in packet: proto = "ICMP"

    if proto:
        stats[proto] += 1
        src = packet[IP].src
        dst = packet[IP].dst
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # 1. Append data to list for CSV report
        captured_data.append([timestamp, proto, src, dst])

        # 2. Trigger UI updates
        update_ui_text(proto, src, dst)

def update_ui_text(proto, src, dst):
    # Update numerical labels
    total = sum(stats.values())
    total_lbl.config(text=str(total))
    tcp_lbl.config(text=str(stats["TCP"]))
    udp_lbl.config(text=str(stats["UDP"]))
    icmp_lbl.config(text=str(stats["ICMP"]))

    # Update real-time log box
    log_box.insert(tk.END, f"{proto:<5} | {src} -> {dst}\n")
    log_box.yview(tk.END)

def save_to_csv():
    """Function to export captured data to a CSV file"""
    if not captured_data:
        messagebox.showwarning("No Data Found", "Please 'START SCAN' first to capture network traffic.")
        return

    # Generate unique filename based on current time
    filename = f"traffic_report_{datetime.now().strftime('%H%M%S')}.csv"
    
    try:
        with open(filename, "w", newline="") as f:
            writer = csv.writer(f)
            # Writing headers
            writer.writerow(["Timestamp", "Protocol", "Source IP", "Destination IP"])
            # Writing packet data
            writer.writerows(captured_data)
        
        messagebox.showinfo("Export Successful", f"Traffic log has been saved as: {filename}")
    except Exception as e:
        messagebox.showerror("Export Error", f"Failed to save the file: {e}")

# ---------------- GRAPH LOGIC ----------------

def update_graph():
    """Refreshes the bar chart visualization"""
    if not running: return
    ax.clear()
    protocols = list(stats.keys())
    counts = list(stats.values())
    colors = ["#22c55e", "#eab308", "#ef4444"]
    
    ax.bar(protocols, counts, color=colors)
    ax.set_facecolor("#1e293b")
    ax.set_title("Traffic Distribution", color="white", fontsize=10)
    ax.tick_params(colors='white')
    canvas.draw()
    
    # Refresh graph every 2 seconds to optimize CPU usage
    root.after(2000, update_graph)

# ---------------- CONTROL ----------------

def start():
    """Starts the sniffing thread"""
    global running
    if not running:
        running = True
        btn_start.config(state=tk.DISABLED)
        # Start sniffing in a background thread to keep GUI responsive
        Thread(target=lambda: sniff(prn=process_packet, store=False), daemon=True).start()
        update_graph()

def stop():
    """Stops the sniffing process"""
    global running
    running = False
    btn_start.config(state=tk.NORMAL)

# ---------------- GUI ----------------

root = tk.Tk()
root.title("Network Traffic Analyzer - Forensic Tool")
root.geometry("1100x750")
root.configure(bg="#0f172a")

# Dashboard Stats Header
frame_stats = tk.Frame(root, bg="#0f172a")
frame_stats.pack(pady=10)

def make_card(txt, col):
    f = tk.Frame(frame_stats, bg="#1e293b", padx=20, pady=10, highlightthickness=1, highlightbackground=col)
    f.pack(side=tk.LEFT, padx=10)
    tk.Label(f, text=txt, fg=col, bg="#1e293b", font=("Arial", 12, "bold")).pack()
    lbl = tk.Label(f, text="0", fg="white", bg="#1e293b", font=("Arial", 20))
    lbl.pack()
    return lbl

total_lbl = make_card("TOTAL PACKETS", "#38bdf8")
tcp_lbl = make_card("TCP", "#22c55e")
udp_lbl = make_card("UDP", "#eab308")
icmp_lbl = make_card("ICMP", "#ef4444")

# Main Visualization Area
main_frame = tk.Frame(root, bg="#0f172a")
main_frame.pack(fill=tk.BOTH, expand=True, padx=20)

# Matplotlib Graph (Left Side)
fig, ax = plt.subplots(figsize=(5, 4), dpi=80)
fig.patch.set_facecolor("#0f172a")
canvas = FigureCanvasTkAgg(fig, master=main_frame)
canvas.get_tk_widget().pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

# Traffic Logs (Right Side)
log_box = tk.Text(main_frame, bg="#020617", fg="#22d3ee", font=("Courier", 10), width=50)
log_box.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=10)

# Control Buttons Frame
btn_frame = tk.Frame(root, bg="#0f172a", pady=20)
btn_frame.pack()

btn_start = tk.Button(btn_frame, text="START SCAN", bg="#22c55e", fg="white", font=("Arial", 10, "bold"), command=start, width=15)
btn_start.pack(side=tk.LEFT, padx=5)

tk.Button(btn_frame, text="STOP", bg="#ef4444", fg="white", font=("Arial", 10, "bold"), command=stop, width=15).pack(side=tk.LEFT, padx=5)

# Export Feature Button
tk.Button(btn_frame, text="EXPORT CSV REPORT", bg="#38bdf8", fg="white", font=("Arial", 10, "bold"), command=save_to_csv, width=20).pack(side=tk.LEFT, padx=5)

root.mainloop()