import os
import pandas as pd
from scapy.all import rdpcap, TCP, IP
import matplotlib.pyplot as plt
import seaborn as sns

# --- Configuration ---
CAPTURE_DIR = "captures"
PLOT_DIR = "plots"
IPERF_PORT = 5201  # Default iperf3 port

# --- Main Functions ---


def parse_pcap(file_path):
    """
    Parses a .pcap file and extracts TCP flow information for the main iperf stream.
    """
    print(f"Parsing {file_path}...")
    packets = rdpcap(file_path)

    data = []
    client_ip, server_ip = None, None

    for packet in packets:
        # We are only interested in TCP/IP packets
        if not (IP in packet and TCP in packet):
            continue

        # The first packet on the iperf port with a SYN flag establishes our flow
        if client_ip is None and (
            packet[TCP].sport == IPERF_PORT or packet[TCP].dport == IPERF_PORT
        ):
            if "S" in packet[TCP].flags:
                client_ip = packet[IP].src
                server_ip = packet[IP].dst
                print(
                    f"Identified iperf stream: Client={client_ip}, Server={server_ip} on port {packet[TCP].dport}"
                )

        # If the flow is established, capture all packets belonging to it
        if client_ip:
            is_client_to_server = (
                packet[IP].src == client_ip and packet[IP].dst == server_ip
            )
            is_server_to_client = (
                packet[IP].src == server_ip and packet[IP].dst == client_ip
            )
            on_iperf_port = (
                packet[TCP].sport == IPERF_PORT or packet[TCP].dport == IPERF_PORT
            )

            if (is_client_to_server or is_server_to_client) and on_iperf_port:
                record = {
                    "timestamp": float(packet.time),
                    "src_ip": packet[IP].src,
                    "dst_ip": packet[IP].dst,
                    "src_port": packet[TCP].sport,
                    "dst_port": packet[TCP].dport,
                    "seq": packet[TCP].seq,
                    "ack": packet[TCP].ack,
                    "flags": str(packet[TCP].flags),
                }
                data.append(record)

    if not data:
        print(
            f"Warning: Could not find any TCP data for an iperf stream on port {IPERF_PORT} in {file_path}."
        )
    else:
        print(
            f"Finished parsing {file_path}. Found {len(data)} packets in the iperf stream."
        )

    df = pd.DataFrame(data)

    # Set a relative timestamp
    if not df.empty:
        df["relative_time"] = df["timestamp"] - df["timestamp"].min()

    return df


def analyze_tcp_flow(df):
    """
    Analyzes the TCP flow data to calculate CWND and detect critical events.
    """
    print("Analyzing TCP flow...")

    # TODO: Estimate Congestion Window (CWND) by tracking "data in flight".
    # TODO: Detect critical events like retransmissions and duplicate ACKs.

    print("Analysis complete.")
    return df


def visualize_data(df, algorithm_name):
    """
    Visualizes the TCP congestion control behavior.
    """
    print(f"Visualizing data for {algorithm_name}...")

    if df.empty:
        print(f"DataFrame is empty for {algorithm_name}. Skipping visualization.")
        return

    # Ensure plot directory exists
    if not os.path.exists(PLOT_DIR):
        os.makedirs(PLOT_DIR)

    # Identify the client (sender) by finding the source of the first packet
    client_ip = df.loc[df["timestamp"].idxmin()]["src_ip"]

    # Filter for packets sent from the client to the server
    sender_df = df[df["src_ip"] == client_ip].copy()
    sender_df.sort_values("relative_time", inplace=True)

    # Plot: Sequence Number over Time
    plt.figure(figsize=(12, 6))
    sns.lineplot(data=sender_df, x="relative_time", y="seq")
    plt.title(f"TCP Sequence Number over Time for {algorithm_name}")
    plt.xlabel("Time (s)")
    plt.ylabel("Sequence Number")
    plt.grid(True)
    plot_path = os.path.join(PLOT_DIR, f"{algorithm_name}_seq_over_time.png")
    plt.savefig(plot_path)
    plt.close()

    print(f"Plot saved to {plot_path}")


def main():
    """
    Main function to run the TCP analysis.
    """
    # Find all .pcap files in the captures directory
    pcap_files = [f for f in os.listdir(CAPTURE_DIR) if f.endswith(".pcap")]

    if not pcap_files:
        print(f"No .pcap files found in '{CAPTURE_DIR}'.")
        print("Please run the experiment script first to generate capture files.")
        return

    for pcap_file in pcap_files:
        file_path = os.path.join(CAPTURE_DIR, pcap_file)
        algorithm_name = pcap_file.split("_")[0]

        # Phase 3: Log Parsing
        df = parse_pcap(file_path)

        if df.empty:
            print(f"No TCP data found for iperf in {pcap_file}. Skipping.")
            continue

        # Phase 4: Comparative Data Analysis
        analyzed_df = analyze_tcp_flow(df)

        # Phase 4: Visualization
        visualize_data(analyzed_df, algorithm_name)

    print("All files processed.")


if __name__ == "__main__":
    main()
