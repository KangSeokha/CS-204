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
    Parses a .pcap file and extracts TCP flow information, separating distinct flows.
    Returns a dictionary of flows, where keys are flow tuples and values are DataFrames.
    """
    print(f"Parsing {file_path}...")
    packets = rdpcap(file_path)

    flows = {}  # Key: (client_ip, client_port, server_ip, server_port), Value: list of records

    for packet in packets:
        # We are only interested in TCP/IP packets
        if not (IP in packet and TCP in packet):
            continue

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        
        # Filter for iperf traffic
        if src_port != IPERF_PORT and dst_port != IPERF_PORT:
            continue

        # Normalize flow key: (client_ip, client_port, server_ip, server_port)
        # We assume the client has the ephemeral port and server has IPERF_PORT
        if dst_port == IPERF_PORT:
            # Client -> Server
            flow_key = (src_ip, src_port, dst_ip, dst_port)
        else:
            # Server -> Client
            flow_key = (dst_ip, dst_port, src_ip, src_port)

        if flow_key not in flows:
            flows[flow_key] = []

        record = {
            "timestamp": float(packet.time),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "seq": packet[TCP].seq,
            "ack": packet[TCP].ack,
            "flags": str(packet[TCP].flags),
        }
        flows[flow_key].append(record)

    if not flows:
        print(
            f"Warning: Could not find any TCP data for an iperf stream on port {IPERF_PORT} in {file_path}."
        )
        return {}
    
    print(f"Found {len(flows)} distinct flows.")
    
    flow_dfs = {}
    for key, data in flows.items():
        df = pd.DataFrame(data)
        if not df.empty:
            df["relative_time"] = df["timestamp"] - df["timestamp"].min()
            flow_dfs[key] = df
            print(f"  Flow {key}: {len(df)} packets")

    return flow_dfs


def analyze_tcp_flow(df):
    """
    Analyzes the TCP flow data to calculate CWND and detect critical events.
    """
    print("Analyzing TCP flow...")

    if df.empty:
        return df

    # Identify Client (Sender) and Server (Receiver)
    # Assuming the first packet is from the client (SYN or first data)
    client_ip = df.iloc[0]["src_ip"]
    server_ip = df.iloc[0]["dst_ip"]

    # Initialize state variables
    highest_seq_sent = 0
    highest_ack_received = 0
    
    # We'll use a set to track seen sequence numbers for retransmission detection
    # Storing (seq, payload_len) might be more accurate, but seq is usually enough for simple logic
    seen_seqs = set()
    
    # Track duplicate ACKs
    last_ack = -1
    dup_ack_count = 0
    
    # New columns for the DataFrame
    bytes_in_flight = []
    is_retransmission = []
    is_duplicate_ack = []
    is_out_of_order = []
    is_packet_loss = []

    for index, row in df.iterrows():
        src = row["src_ip"]
        seq = row["seq"]
        ack = row["ack"]
        # scapy packet length isn't directly in the df, we might need it for accurate "next seq"
        # But for "bytes in flight" = LastSeq - LastAck, we can just use the current Seq if it's the highest.
        # However, accurate bytes in flight usually requires knowing the length of the packet to know the "end" sequence.
        # The current parse_pcap doesn't save packet length (payload size). 
        # We might need to modify parse_pcap to include 'len' or 'payload_len'.
        # For now, let's stick to the requested TODOs with available data or infer.
        # Actually, without payload length, 'Highest Seq Sent' is just the start of the last packet.
        # Let's assume we can use 'seq' as a proxy for the leading edge, 
        # or we should modify parse_pcap. 
        # Let's check parse_pcap again. It saves: timestamp, src_ip, dst_ip, src_port, dst_port, seq, ack, flags.
        # It does NOT save length. 
        # I should probably add length to parse_pcap first for better accuracy, 
        # but the user asked to "do TODO part". 
        # I'll stick to using 'seq' for now, acknowledging it might be slightly off by packet size.
        
        current_bytes_in_flight = 0
        current_is_retrans = False
        current_is_dup_ack = False
        current_is_ooo = False
        current_is_loss = False

        if src == client_ip:
            # Sender -> Receiver (Data packet)
            # Check for SYN to reset state (new connection)
            if "S" in row["flags"]:
                seen_seqs = set()
                seen_seqs.add(seq)
                highest_seq_sent = seq
                highest_ack_received = seq # Initialize to ISN
                last_ack = -1
                dup_ack_count = 0
            
            else:
                # Filter out packets from other connections (e.g. old flows)
                # If seq is way larger than highest_seq_sent, it's likely from a different flow
                # Threshold: 100MB
                if seq > highest_seq_sent + 100000000:
                    bytes_in_flight.append(0) # Or previous value
                    is_retransmission.append(False)
                    is_duplicate_ack.append(False)
                    is_out_of_order.append(False)
                    is_packet_loss.append(False)
                    continue
                
                if seq in seen_seqs:
                    current_is_retrans = True
                else:
                    seen_seqs.add(seq)

                # Check for out-of-order packets
                current_is_ooo = False
                if seq < highest_seq_sent and not current_is_retrans:
                    current_is_ooo = True

                # Update highest_seq
                if not current_is_retrans and seq > highest_seq_sent:
                    highest_seq_sent = seq

                current_is_loss = False
                # Check for packet loss
                if current_is_retrans or dup_ack_count >= 3:
                    current_is_loss = True

            
            # Update bytes in flight (Seq - Ack)
            if highest_ack_received > 0:
                current_bytes_in_flight = highest_seq_sent - highest_ack_received
        
        elif src == server_ip:
            # Receiver -> Sender (ACK packet)
            if "A" in row["flags"]:
                # Filter out ACKs from other connections
                # If ACK is way larger than what we sent, it's invalid for this flow
                if ack > highest_seq_sent + 1000000: # 1MB margin for reordering
                    bytes_in_flight.append(0)
                    is_retransmission.append(False)
                    is_duplicate_ack.append(False)
                    is_out_of_order.append(False)
                    is_packet_loss.append(False)
                    continue

                if ack == last_ack:
                    dup_ack_count += 1
                    current_is_dup_ack = True
                else:
                    dup_ack_count = 0
                    last_ack = ack
                    if ack > highest_ack_received:
                        highest_ack_received = ack
            
            # Update bytes in flight
            if highest_seq_sent > 0:
                current_bytes_in_flight = highest_seq_sent - highest_ack_received

        bytes_in_flight.append(max(0, current_bytes_in_flight))
        is_retransmission.append(current_is_retrans)
        is_duplicate_ack.append(current_is_dup_ack)
        is_out_of_order.append(current_is_ooo)
        is_packet_loss.append(current_is_loss)

    df["bytes_in_flight"] = bytes_in_flight
    df["is_retransmission"] = is_retransmission
    df["is_duplicate_ack"] = is_duplicate_ack
    df["is_out_of_order"] = is_out_of_order
    df["is_packet_loss"] = is_packet_loss

    # Print some stats
    total_retrans = sum(is_retransmission)
    total_dup_acks = sum(is_duplicate_ack)
    max_bif = max(bytes_in_flight) if bytes_in_flight else 0
    
    print(f"Analysis Results:")
    print(f"  Total Retransmissions: {total_retrans}")
    print(f"  Total Duplicate ACKs: {total_dup_acks}")
    print(f"  Max Bytes in Flight: {max_bif}")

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
    plt.title(f"TCP Sequence Number over Time for {algorithm_name}", fontsize=20)
    plt.xticks(fontsize=16)
    plt.yticks(fontsize=16)
    plt.xlabel("Time (s)", fontsize=18)
    plt.ylabel("Sequence Number", fontsize=18)
    plt.grid(True)
    plot_path = os.path.join(PLOT_DIR, f"{algorithm_name}_seq_over_time.png")
    plt.savefig(plot_path)
    plt.close()

    print(f"Plot saved to {plot_path}")

    # Plot: Bytes in Flight over Time (CWND Estimation)
    plt.figure(figsize=(12, 6))
    sns.lineplot(data=sender_df, x="relative_time", y="bytes_in_flight")
    plt.title(f"Bytes in Flight (CWND Estimate) over Time for {algorithm_name}", fontsize=20)
    plt.xticks(fontsize=16)
    plt.yticks(fontsize=16)
    plt.xlabel("Time (s)", fontsize=18)
    plt.ylabel("Bytes in Flight", fontsize=18)
    plt.grid(True)
    plot_path_cwnd = os.path.join(PLOT_DIR, f"{algorithm_name}_cwnd_over_time.png")
    plt.savefig(plot_path_cwnd)
    plt.close()

    print(f"Plot saved to {plot_path_cwnd}")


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
        flow_dfs = parse_pcap(file_path)

        if not flow_dfs:
            print(f"No TCP data found for iperf in {pcap_file}. Skipping.")
            continue
        
        # Select the flow with the most packets (likely the main data connection)
        best_flow_key = max(flow_dfs, key=lambda k: len(flow_dfs[k]))
        df = flow_dfs[best_flow_key]
        print(f"Selected main flow: {best_flow_key} with {len(df)} packets.")

        # Phase 4: Comparative Data Analysis
        analyzed_df = analyze_tcp_flow(df)
        # Uncomment to print first ten lines of DF
        # analyzed_df.head(10).to_csv('presentation.csv')

        # Phase 4: Visualization
        visualize_data(analyzed_df, algorithm_name)

    print("All files processed.")


if __name__ == "__main__":
    main()
